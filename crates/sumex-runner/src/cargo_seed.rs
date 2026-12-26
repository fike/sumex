// SPDX-License-Identifier: Apache-2.0

use super::cargo_slots::derive_repo_scope_for_id;
use super::overlay::OverlayMount;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Instant, SystemTime};
use tracing::warn;

pub const SEEDED_MARKER_FILENAME: &str = ".sumex-seeded";
const OVERLAY_SUBDIR: &str = ".overlay";
const MAX_SEED_SYMLINK_DEPTH: usize = 64;
const SEED_GENERATIONS_DIR: &str = ".generations";
const RETAINED_SEED_GENERATIONS: usize = 3;
const STALE_STAGING_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(3600);
const MIN_SEED_PUBLISH_FREE_BYTES: u64 = 512 * 1024 * 1024;
const SEED_PUBLISH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
const SEED_PUBLISH_CANCEL_GRACE: std::time::Duration = std::time::Duration::from_secs(5);
static SEED_GEN_SEQ: AtomicU64 = AtomicU64::new(0);
static SEED_PUBLISH_SEM: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(1)));

#[cfg(unix)]
fn next_seed_generation_name(toolchain_fingerprint: &str) -> String {
    let ts_ns = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = SEED_GEN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "{toolchain_fingerprint}-{ts_ns:020}-{seq:08}-{}",
        ulid::Ulid::generate()
    )
}

/// Strategy for staging a read-only base `CARGO_TARGET_DIR` seed into an ephemeral worker slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CargoTargetSeedMode {
    /// Try zero-copy OverlayFS first (`fuse-overlayfs` / kernel `overlay`), falling back to bounded copy.
    #[default]
    Auto,
    /// Require OverlayFS mount inside the ephemeral slot; fall back to cold build if unsupported.
    OverlayOnly,
    /// Always copy the seed into the ephemeral slot (subject to `max_copy_bytes`).
    CopyOnly,
}

impl CargoTargetSeedMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::OverlayOnly => "overlay",
            Self::CopyOnly => "copy",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "overlay" => Some(Self::OverlayOnly),
            "copy" => Some(Self::CopyOnly),
            _ => None,
        }
    }
}

/// Read-only base `CARGO_TARGET_DIR` seed configuration scoped by `repo_id` and `rustc` fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoTargetSeedConfig {
    pub seed_root: PathBuf,
    pub mode: CargoTargetSeedMode,
    pub max_copy_bytes: u64,
    pub toolchain_fingerprint: String,
}

/// Structured outcome emitted for compilation cache seeding metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoTargetSeedOutcome {
    Disabled,
    AlreadySeeded,
    HitOverlay,
    HitCopy,
    Miss,
    SkippedTooLarge,
    Error,
}

impl CargoTargetSeedOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::AlreadySeeded => "already_seeded",
            Self::HitOverlay => "hit_overlay",
            Self::HitCopy => "hit_copy",
            Self::Miss => "miss",
            Self::SkippedTooLarge => "skipped_too_large",
            Self::Error => "error",
        }
    }
}

/// Report returned after attempting to seed a worker slot's `CARGO_TARGET_DIR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CargoTargetSeedReport {
    pub outcome: CargoTargetSeedOutcome,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeedScanResult {
    Ready(u64),
    TooLarge,
}

/// Computes deterministic `"rustc-<sha256[..16]>"` fingerprint from trimmed `rustc -vV` output.
pub fn compute_rustc_toolchain_fingerprint(rustc_verbose_version: &str) -> String {
    let digest = Sha256::digest(rustc_verbose_version.trim().as_bytes());
    let hex_full = hex::encode(digest);
    let prefix = hex_full.get(..16).unwrap_or(hex_full.as_str());
    format!("rustc-{prefix}")
}

/// Runs `rustc -vV` locally and returns its deterministic toolchain fingerprint when available.
pub fn detect_local_rustc_toolchain_fingerprint() -> Option<String> {
    let output = Command::new("rustc").arg("-vV").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(compute_rustc_toolchain_fingerprint(trimmed))
}

fn is_safe_seed_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Resolves `<seed_root>/<repo_scope>/<toolchain_fingerprint>` strictly inside canonical `seed_root`.
pub fn resolve_confined_seed_dir(
    seed_root: &Path,
    repo_scope: &str,
    toolchain_fingerprint: &str,
) -> std::io::Result<Option<PathBuf>> {
    if !is_safe_seed_segment(repo_scope) || !is_safe_seed_segment(toolchain_fingerprint) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid seed path segment",
        ));
    }
    if !seed_root.exists() {
        return Ok(None);
    }
    let canon_root = std::fs::canonicalize(seed_root)?;
    let candidate = canon_root.join(repo_scope).join(toolchain_fingerprint);
    if std::fs::symlink_metadata(&candidate).is_err() {
        return Ok(None);
    }
    let canon_candidate = std::fs::canonicalize(&candidate)?;
    if !canon_candidate.starts_with(&canon_root) || !canon_candidate.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "seed directory escapes seed_root",
        ));
    }
    Ok(Some(canon_candidate))
}

fn should_skip_seed_entry(name: &std::ffi::OsStr) -> bool {
    name == "incremental"
        || name == ".cargo-lock"
        || name == SEEDED_MARKER_FILENAME
        || name == OVERLAY_SUBDIR
        || name == "mutants.out"
        || name == "mutants.out.old"
        || name == "doc"
        || name == "tmp"
}

fn validate_seed_symlink_confined(root: &Path, link_path: &Path) -> std::io::Result<PathBuf> {
    let raw_target = std::fs::read_link(link_path)?;
    if raw_target.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "absolute seed symlink not permitted: {}",
                link_path.display()
            ),
        ));
    }
    let canon_target = std::fs::canonicalize(link_path).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("seed symlink target unresolvable: {}", link_path.display()),
        )
    })?;
    if !canon_target.starts_with(root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "seed symlink escapes seed directory: {}",
                link_path.display()
            ),
        ));
    }
    Ok(raw_target)
}

fn scan_seed_tree_confined(
    root: &Path,
    dir: &Path,
    depth: usize,
    max_bytes: Option<u64>,
    total: &mut u64,
) -> std::io::Result<bool> {
    if depth > MAX_SEED_SYMLINK_DEPTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "seed directory nesting exceeded safety limit",
        ));
    }
    for entry_res in std::fs::read_dir(dir)? {
        let entry = entry_res?;
        let name = entry.file_name();
        if should_skip_seed_entry(&name) {
            continue;
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            validate_seed_symlink_confined(root, &path)?;
            continue;
        }
        if meta.is_dir() {
            if !scan_seed_tree_confined(root, &path, depth + 1, max_bytes, total)? {
                return Ok(false);
            }
        } else if meta.is_file() {
            *total = total.saturating_add(meta.len());
            if let Some(limit) = max_bytes
                && *total > limit
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn verify_seed_tree_confined(
    seed_dir: &Path,
    max_bytes: Option<u64>,
) -> std::io::Result<SeedScanResult> {
    let canon_seed = std::fs::canonicalize(seed_dir)?;
    let mut total = 0u64;
    if scan_seed_tree_confined(&canon_seed, &canon_seed, 0, max_bytes, &mut total)? {
        Ok(SeedScanResult::Ready(total))
    } else {
        Ok(SeedScanResult::TooLarge)
    }
}

#[cfg(unix)]
fn owner_writable_mode(mode: u32, is_dir: bool) -> Option<u32> {
    let extra = if is_dir { 0o700 } else { 0o200 };
    (mode & extra != extra).then_some(mode | extra)
}

#[cfg(unix)]
fn ensure_owner_writable(path: &Path, is_dir: bool) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to modify permissions on symlink",
        ));
    }
    let mut perms = meta.permissions();
    if let Some(new_mode) = owner_writable_mode(perms.mode(), is_dir) {
        perms.set_mode(new_mode);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_cap_dir_owner_writable(dir: &cap_std::fs::Dir) -> std::io::Result<()> {
    use cap_std::fs::PermissionsExt as _;
    let meta = dir.dir_metadata()?;
    let mut perms = meta.permissions();
    if let Some(new_mode) = owner_writable_mode(perms.mode(), true) {
        perms.set_mode(new_mode);
        dir.set_permissions(".", perms)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_cap_dir_owner_writable(_dir: &cap_std::fs::Dir) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn ensure_cap_file_owner_writable(file: &cap_std::fs::File) -> std::io::Result<()> {
    use cap_std::fs::PermissionsExt as _;
    let meta = file.metadata()?;
    let mut perms = meta.permissions();
    if let Some(new_mode) = owner_writable_mode(perms.mode(), false) {
        perms.set_mode(new_mode);
        file.set_permissions(perms)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_cap_file_owner_writable(_file: &cap_std::fs::File) -> std::io::Result<()> {
    Ok(())
}

/// Returns the external seeded-marker path stored beside `slot_dir` so untrusted
/// step code running inside `slot_dir` cannot delete or tamper with it.
pub fn seeded_marker_path_for_slot(slot_dir: &Path) -> Option<PathBuf> {
    let parent = slot_dir.parent()?;
    let name = slot_dir.file_name()?;
    Some(parent.join(format!(".{}.sumex-seeded", name.to_string_lossy())))
}

#[cfg(not(unix))]
fn ensure_owner_writable(_path: &Path, _is_dir: bool) -> std::io::Result<()> {
    Ok(())
}

fn handle_create_dir_result(res: std::io::Result<()>) -> std::io::Result<()> {
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

fn copy_or_reflink_file<F>(
    src_file: &mut std::fs::File,
    dst_file: &mut cap_std::fs::File,
    try_reflink: F,
) -> std::io::Result<bool>
where
    F: FnOnce(&std::fs::File, &cap_std::fs::File) -> bool,
{
    if try_reflink(src_file, dst_file) {
        return Ok(true);
    }
    std::io::copy(src_file, dst_file)?;
    Ok(false)
}

fn check_seed_cancel(cancel: Option<&AtomicBool>) -> std::io::Result<()> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "seed publish cancelled",
        ));
    }
    Ok(())
}

fn copy_seed_tree_confined(
    canon_root: &Path,
    src_dir: &Path,
    dst_cap_dir: &cap_std::fs::Dir,
    depth: usize,
    cancel: Option<&AtomicBool>,
) -> std::io::Result<()> {
    check_seed_cancel(cancel)?;
    if depth > MAX_SEED_SYMLINK_DEPTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "seed directory nesting exceeded safety limit",
        ));
    }
    ensure_cap_dir_owner_writable(dst_cap_dir)?;

    for entry_res in std::fs::read_dir(src_dir)? {
        check_seed_cancel(cancel)?;
        let entry = entry_res?;
        let name = entry.file_name();
        if should_skip_seed_entry(&name) {
            continue;
        }
        let src_path = entry.path();
        let meta = std::fs::symlink_metadata(&src_path)?;
        let existing_meta = dst_cap_dir.symlink_metadata(&name).ok();
        if existing_meta
            .as_ref()
            .is_some_and(|m| m.file_type().is_symlink())
        {
            dst_cap_dir.remove_file(&name)?;
        }
        if meta.file_type().is_symlink() {
            let raw_target = validate_seed_symlink_confined(canon_root, &src_path)?;
            if let Ok(m) = dst_cap_dir.symlink_metadata(&name) {
                if m.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "refusing to replace directory with seed symlink",
                    ));
                }
                dst_cap_dir.remove_file(&name)?;
            }
            #[cfg(unix)]
            dst_cap_dir.symlink(&raw_target, &name)?;
            #[cfg(not(unix))]
            {
                let _ = raw_target;
            }
            continue;
        }
        if meta.is_dir() {
            if let Ok(m) = dst_cap_dir.symlink_metadata(&name)
                && !m.is_dir()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to traverse non-directory destination in seed staging",
                ));
            }
            handle_create_dir_result(dst_cap_dir.create_dir(&name))?;
            let check_meta = dst_cap_dir.symlink_metadata(&name)?;
            if !check_meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing symlinked destination directory during seed staging",
                ));
            }
            let child_dst = dst_cap_dir.open_dir(&name)?;
            copy_seed_tree_confined(canon_root, &src_path, &child_dst, depth + 1, cancel)?;
        } else if meta.is_file() {
            if let Ok(m) = dst_cap_dir.symlink_metadata(&name) {
                if m.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "refusing to replace directory with seed file",
                    ));
                }
                dst_cap_dir.remove_file(&name)?;
            }
            let mut src_file = std::fs::File::open(&src_path)?;
            let mut opts = cap_std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            let mut dst_file = dst_cap_dir.open_with(&name, &opts)?;
            copy_or_reflink_file(&mut src_file, &mut dst_file, |src, dst| {
                #[cfg(unix)]
                {
                    dst.try_clone()
                        .ok()
                        .is_some_and(|d| super::try_reflink_files(src, &d.into_std()).is_ok())
                }
                #[cfg(not(unix))]
                {
                    let _ = (src, dst);
                    false
                }
            })?;
            ensure_cap_file_owner_writable(&dst_file)?;
        }
    }
    Ok(())
}

fn copy_seed_tree(
    canon_root: &Path,
    src_dir: &Path,
    dst_dir: &Path,
    depth: usize,
    cancel: Option<&AtomicBool>,
) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dst_dir) {
        if !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing symlinked or non-directory slot_dir during seed staging",
            ));
        }
    } else {
        std::fs::create_dir_all(dst_dir)?;
    }
    let dst_cap_dir = cap_std::fs::Dir::open_ambient_dir(dst_dir, cap_std::ambient_authority())?;
    copy_seed_tree_confined(canon_root, src_dir, &dst_cap_dir, depth, cancel)
}

/// Returns `true` when `path` is a `merged` directory nested directly under a slot's `.overlay/<tmp>/` tree.
pub fn is_cargo_seed_overlay_merged_dir(path: &Path, is_dir: bool) -> bool {
    is_dir
        && path.file_name() == Some(std::ffi::OsStr::new("merged"))
        && path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            == Some(std::ffi::OsStr::new(OVERLAY_SUBDIR))
}

fn normalize_slot_key(slot_dir: &Path) -> PathBuf {
    std::fs::canonicalize(slot_dir).unwrap_or_else(|_| slot_dir.to_path_buf())
}

fn evict_seed_overlay_with(
    active_overlays: &Mutex<HashMap<PathBuf, OverlayMount>>,
    slot_dir: &Path,
    mut unmount_fn: impl FnMut(&mut OverlayMount) -> bool,
) -> bool {
    let slot_key = normalize_slot_key(slot_dir);
    let mut guard = active_overlays
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let key = if guard.contains_key(&slot_key) {
        Some(slot_key)
    } else if guard.contains_key(slot_dir) {
        Some(slot_dir.to_path_buf())
    } else {
        None
    };
    let Some(key) = key else {
        return true;
    };
    let unmounted = match guard.get_mut(&key) {
        Some(mount) => unmount_fn(mount),
        None => true,
    };
    if unmounted {
        guard.remove(&key);
    }
    unmounted
}

pub(super) fn evict_seed_overlay_for_slot(
    active_overlays: &Mutex<HashMap<PathBuf, OverlayMount>>,
    slot_dir: &Path,
) -> bool {
    evict_seed_overlay_with(active_overlays, slot_dir, OverlayMount::unmount)
}

/// Stages a read-only base `CARGO_TARGET_DIR` seed into `slot_dir`, returning the effective target directory.
pub(super) fn stage_seed_into_slot(
    slot_dir: &Path,
    cfg: &CargoTargetSeedConfig,
    repo_scope: &str,
    active_overlays: &Mutex<HashMap<PathBuf, OverlayMount>>,
) -> (PathBuf, CargoTargetSeedReport) {
    let t0 = Instant::now();
    if let Ok(meta) = std::fs::symlink_metadata(slot_dir)
        && !meta.is_dir()
    {
        warn!(
            slot_dir = %slot_dir.display(),
            "refusing symlinked or non-directory Cargo target slot"
        );
        return (
            slot_dir.to_path_buf(),
            CargoTargetSeedReport {
                outcome: CargoTargetSeedOutcome::Error,
                duration_ms: t0.elapsed().as_millis() as u64,
            },
        );
    }
    let slot_key = normalize_slot_key(slot_dir);
    {
        let guard = active_overlays
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = guard.get(&slot_key) {
            return (
                existing.merged_dir.clone(),
                CargoTargetSeedReport {
                    outcome: CargoTargetSeedOutcome::AlreadySeeded,
                    duration_ms: 0,
                },
            );
        }
    }
    let marker_path = seeded_marker_path_for_slot(slot_dir)
        .unwrap_or_else(|| slot_dir.join(SEEDED_MARKER_FILENAME));
    if std::fs::symlink_metadata(&marker_path).is_ok_and(|m| m.file_type().is_file()) {
        return (
            slot_dir.to_path_buf(),
            CargoTargetSeedReport {
                outcome: CargoTargetSeedOutcome::AlreadySeeded,
                duration_ms: 0,
            },
        );
    }

    let seed_dir = match resolve_confined_seed_dir(
        &cfg.seed_root,
        repo_scope,
        &cfg.toolchain_fingerprint,
    ) {
        Ok(Some(dir)) => dir,
        Ok(None) => {
            return (
                slot_dir.to_path_buf(),
                CargoTargetSeedReport {
                    outcome: CargoTargetSeedOutcome::Miss,
                    duration_ms: t0.elapsed().as_millis() as u64,
                },
            );
        }
        Err(err) => {
            warn!(
                repo_scope = %repo_scope,
                error = %err,
                "rejected invalid or escaping Cargo target seed directory; falling back to cold build"
            );
            return (
                slot_dir.to_path_buf(),
                CargoTargetSeedReport {
                    outcome: CargoTargetSeedOutcome::Error,
                    duration_ms: t0.elapsed().as_millis() as u64,
                },
            );
        }
    };

    if matches!(
        cfg.mode,
        CargoTargetSeedMode::Auto | CargoTargetSeedMode::OverlayOnly
    ) {
        // Always validate symlinks before mounting OverlayFS.
        if let Err(err) = verify_seed_tree_confined(&seed_dir, None) {
            warn!(
                seed_dir = %seed_dir.display(),
                error = %err,
                "rejected unsafe Cargo target seed tree; falling back to cold build"
            );
            return (
                slot_dir.to_path_buf(),
                CargoTargetSeedReport {
                    outcome: CargoTargetSeedOutcome::Error,
                    duration_ms: t0.elapsed().as_millis() as u64,
                },
            );
        }
        let overlay_parent = slot_dir.join(OVERLAY_SUBDIR);
        if let Ok(meta) = std::fs::symlink_metadata(&overlay_parent)
            && !meta.is_dir()
        {
            warn!(
                overlay_parent = %overlay_parent.display(),
                "refusing symlinked or non-directory .overlay path in Cargo target slot"
            );
            return (
                slot_dir.to_path_buf(),
                CargoTargetSeedReport {
                    outcome: CargoTargetSeedOutcome::Error,
                    duration_ms: t0.elapsed().as_millis() as u64,
                },
            );
        }
        match OverlayMount::try_mount_in(&seed_dir, &overlay_parent) {
            Ok(mount) => {
                let merged = mount.merged_dir.clone();
                let mut guard = active_overlays
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.insert(slot_key.clone(), mount);
                return (
                    merged,
                    CargoTargetSeedReport {
                        outcome: CargoTargetSeedOutcome::HitOverlay,
                        duration_ms: t0.elapsed().as_millis() as u64,
                    },
                );
            }
            Err(err) => {
                if cfg.mode == CargoTargetSeedMode::OverlayOnly {
                    warn!(
                        seed_dir = %seed_dir.display(),
                        error = %err,
                        "OverlayFS seed mount failed in overlay-only mode; falling back to cold build"
                    );
                    return (
                        slot_dir.to_path_buf(),
                        CargoTargetSeedReport {
                            outcome: CargoTargetSeedOutcome::Error,
                            duration_ms: t0.elapsed().as_millis() as u64,
                        },
                    );
                }
            }
        }
    }

    match verify_seed_tree_confined(&seed_dir, Some(cfg.max_copy_bytes)) {
        Ok(SeedScanResult::Ready(_)) => {}
        Ok(SeedScanResult::TooLarge) => {
            return (
                slot_dir.to_path_buf(),
                CargoTargetSeedReport {
                    outcome: CargoTargetSeedOutcome::SkippedTooLarge,
                    duration_ms: t0.elapsed().as_millis() as u64,
                },
            );
        }
        Err(err) => {
            warn!(
                seed_dir = %seed_dir.display(),
                error = %err,
                "failed sizing Cargo target seed tree; falling back to cold build"
            );
            return (
                slot_dir.to_path_buf(),
                CargoTargetSeedReport {
                    outcome: CargoTargetSeedOutcome::Error,
                    duration_ms: t0.elapsed().as_millis() as u64,
                },
            );
        }
    }

    if let Err(err) = copy_seed_tree(&seed_dir, &seed_dir, slot_dir, 0, None) {
        warn!(
            seed_dir = %seed_dir.display(),
            slot_dir = %slot_dir.display(),
            error = %err,
            "failed copying Cargo target seed into slot; falling back to cold build"
        );
        return (
            slot_dir.to_path_buf(),
            CargoTargetSeedReport {
                outcome: CargoTargetSeedOutcome::Error,
                duration_ms: t0.elapsed().as_millis() as u64,
            },
        );
    }

    let _ = std::fs::write(&marker_path, b"seeded\n");
    (
        slot_dir.to_path_buf(),
        CargoTargetSeedReport {
            outcome: CargoTargetSeedOutcome::HitCopy,
            duration_ms: t0.elapsed().as_millis() as u64,
        },
    )
}

#[cfg(unix)]
fn ensure_tree_owner_writable(dir: &Path) {
    let _ = ensure_owner_writable(dir, true);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            ensure_tree_owner_writable(&path);
        } else if meta.is_file() {
            let _ = ensure_owner_writable(&path, false);
        }
    }
}

#[cfg(unix)]
fn prune_old_seed_generations(gens_dir: &Path, toolchain_fingerprint: &str, keep_name: &str) {
    let prefix = format!("{toolchain_fingerprint}-");
    let Ok(entries) = std::fs::read_dir(gens_dir) else {
        return;
    };
    let mut gens: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let ft = e.file_type().ok()?;
            if !ft.is_dir() {
                return None;
            }
            let name = e.file_name().to_str()?.to_string();
            name.starts_with(&prefix).then_some(name)
        })
        .collect();
    gens.sort();
    let to_remove = gens.len().saturating_sub(RETAINED_SEED_GENERATIONS);
    for name in gens.into_iter().filter(|n| n != keep_name).take(to_remove) {
        let old_dir = gens_dir.join(name);
        ensure_tree_owner_writable(&old_dir);
        let _ = std::fs::remove_dir_all(&old_dir);
    }
}

/// Configuration for automatic post-merge `CARGO_TARGET_DIR` seed hydration from Pool A workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoTargetSeedPublishConfig {
    pub seed_root: PathBuf,
    pub toolchain_fingerprint: String,
    pub min_interval: std::time::Duration,
}

/// Structured outcome emitted for automatic post-merge seed hydration metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedHydrationOutcome {
    Published,
    Skipped,
    Error,
}

impl SeedHydrationOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Skipped => "skipped",
            Self::Error => "error",
        }
    }
}

/// Report returned after attempting post-merge seed hydration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedHydrationReport {
    pub outcome: SeedHydrationOutcome,
    pub duration_ms: u64,
}

fn is_codegen_file_name(name: &str, in_deps_dir: bool) -> bool {
    if name.starts_with('.') {
        return false;
    }
    if in_deps_dir {
        name.ends_with(".rlib")
            || name.ends_with(".a")
            || name.ends_with(".so")
            || name.ends_with(".dylib")
            || name.ends_with(".dll")
            || name.ends_with(".exe")
    } else {
        !name.ends_with(".rmeta") && !name.ends_with(".d")
    }
}

fn dir_has_codegen_files(dir: &Path, in_deps_dir: bool) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.filter_map(Result::ok) {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|n| is_codegen_file_name(n, in_deps_dir))
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `slot_dir` contains codegen-bearing build artifacts under `debug`,
/// `release`, or `llvm-cov-target` (ignoring `.rmeta`-only, `.d`, hidden, `.fingerprint`, and
/// `incremental` metadata trees produced by `cargo check`).
pub fn has_cargo_target_artifacts(slot_dir: &Path) -> bool {
    for profile in ["debug", "release", "llvm-cov-target"] {
        let dir = slot_dir.join(profile);
        if !dir.is_dir() {
            continue;
        }
        if dir_has_codegen_files(&dir, false)
            || dir_has_codegen_files(&dir.join("deps"), true)
            || (profile == "llvm-cov-target"
                && dir_has_codegen_files(&dir.join("debug").join("deps"), true))
        {
            return true;
        }
    }
    false
}

/// Fail-closed policy deciding whether a completed step may hydrate the shared Pool B seed tree.
pub fn should_hydrate_cargo_target_seed(
    step: &sumex_core::StepSpec,
    ctx: &super::StepDispatchContext,
    exit_code: i32,
) -> bool {
    exit_code == 0
        && ctx.hydrate_cargo_target_seed
        && ctx.allow_compiler_cache_write
        && !ctx.require_ephemeral_vm
        && !ctx.repo_id.trim().is_empty()
        && !ctx.risk_level.eq_ignore_ascii_case("HIGH")
        && step.isolation != sumex_core::IsolationTier::EphemeralVm
        && step.stage != sumex_core::Stage::Release
}

fn is_seed_publish_rate_limited(
    elapsed: std::time::Duration,
    min_interval: std::time::Duration,
) -> bool {
    elapsed < min_interval
}

fn reap_stale_staging_dirs(gens_dir: &Path, max_age: std::time::Duration) {
    let now = SystemTime::now();
    let Ok(entries) = std::fs::read_dir(gens_dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(".staging-") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= max_age);
        if stale {
            #[cfg(unix)]
            ensure_tree_owner_writable(&path);
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

fn has_sufficient_seed_disk_space(seed_root: &Path, min_free_bytes: u64) -> bool {
    if min_free_bytes == 0 {
        return true;
    }
    super::fs_usage::filesystem_space_bytes(seed_root)
        .is_none_or(|space| space.available_bytes >= min_free_bytes)
}

fn is_marker_age_fresh(age: std::time::Duration, min_interval: std::time::Duration) -> bool {
    !min_interval.is_zero() && age < min_interval
}

fn is_marker_file_fresh(marker_path: &Path, min_interval: std::time::Duration) -> bool {
    if min_interval.is_zero() {
        return false;
    }
    std::fs::symlink_metadata(marker_path)
        .ok()
        .filter(|m| m.file_type().is_file())
        .and_then(|m| m.modified().ok())
        .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
        .is_some_and(|age| is_marker_age_fresh(age, min_interval))
}

struct SeedPublishTimeouts {
    timeout: std::time::Duration,
    cancel_grace: std::time::Duration,
}

pub(super) async fn maybe_publish_cargo_target_seed(
    cfg: &CargoTargetSeedPublishConfig,
    target_dir: &Path,
    step: &sumex_core::StepSpec,
    ctx: &super::StepDispatchContext,
    exit_code: i32,
    last_publish: &Mutex<HashMap<String, Instant>>,
) -> Option<SeedHydrationReport> {
    maybe_publish_cargo_target_seed_with_timeout(
        cfg,
        target_dir,
        step,
        ctx,
        exit_code,
        last_publish,
        SeedPublishTimeouts {
            timeout: SEED_PUBLISH_TIMEOUT,
            cancel_grace: SEED_PUBLISH_CANCEL_GRACE,
        },
    )
    .await
}

async fn maybe_publish_cargo_target_seed_with_timeout(
    cfg: &CargoTargetSeedPublishConfig,
    target_dir: &Path,
    step: &sumex_core::StepSpec,
    ctx: &super::StepDispatchContext,
    exit_code: i32,
    last_publish: &Mutex<HashMap<String, Instant>>,
    timeouts: SeedPublishTimeouts,
) -> Option<SeedHydrationReport> {
    if !should_hydrate_cargo_target_seed(step, ctx, exit_code) {
        return None;
    }
    if !has_cargo_target_artifacts(target_dir) {
        return Some(SeedHydrationReport {
            outcome: SeedHydrationOutcome::Skipped,
            duration_ms: 0,
        });
    }
    let repo_id = ctx.repo_id.trim().to_string();
    let rate_key = format!("{repo_id}::{}", cfg.toolchain_fingerprint);
    let claimed_at = Instant::now();
    {
        let mut guard = last_publish
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard
            .get(&rate_key)
            .is_some_and(|prev| is_seed_publish_rate_limited(prev.elapsed(), cfg.min_interval))
        {
            return Some(SeedHydrationReport {
                outcome: SeedHydrationOutcome::Skipped,
                duration_ms: 0,
            });
        }
        guard.insert(rate_key.clone(), claimed_at);
    }
    let Ok(publish_permit) = std::sync::Arc::clone(&SEED_PUBLISH_SEM).try_acquire_owned() else {
        let mut guard = last_publish
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.get(&rate_key).copied() == Some(claimed_at) {
            guard.remove(&rate_key);
        }
        return Some(SeedHydrationReport {
            outcome: SeedHydrationOutcome::Skipped,
            duration_ms: 0,
        });
    };
    let src = target_dir.to_path_buf();
    let seed_root = cfg.seed_root.clone();
    let fp = cfg.toolchain_fingerprint.clone();
    let min_interval = cfg.min_interval;
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let cancel_bg = std::sync::Arc::clone(&cancel);
    let t0 = Instant::now();
    let mut handle = tokio::task::spawn_blocking(move || {
        let _permit = publish_permit;
        publish_cargo_target_seed_with_options_and_cancel(
            &src,
            &seed_root,
            &repo_id,
            &fp,
            min_interval,
            MIN_SEED_PUBLISH_FREE_BYTES,
            Some(cancel_bg.as_ref()),
        )
    });
    let res = tokio::time::timeout(timeouts.timeout, &mut handle).await;
    let duration_ms = t0.elapsed().as_millis() as u64;
    let clear_claim = |map: &Mutex<HashMap<String, Instant>>| {
        let mut guard = map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.get(&rate_key).copied() == Some(claimed_at) {
            guard.remove(&rate_key);
        }
    };
    match res {
        Ok(Ok(Ok(Some(_)))) => Some(SeedHydrationReport {
            outcome: SeedHydrationOutcome::Published,
            duration_ms,
        }),
        Ok(Ok(Ok(None))) => Some(SeedHydrationReport {
            outcome: SeedHydrationOutcome::Skipped,
            duration_ms,
        }),
        Ok(Ok(Err(err))) => {
            clear_claim(last_publish);
            warn!(
                error = %err,
                "automatic post-merge Cargo target seed hydration failed; step result preserved"
            );
            Some(SeedHydrationReport {
                outcome: SeedHydrationOutcome::Error,
                duration_ms,
            })
        }
        Ok(Err(err)) => {
            clear_claim(last_publish);
            warn!(
                error = %err,
                "automatic post-merge Cargo target seed hydration task panicked; step result preserved"
            );
            Some(SeedHydrationReport {
                outcome: SeedHydrationOutcome::Error,
                duration_ms,
            })
        }
        Err(_) => {
            cancel.store(true, Ordering::Release);
            let _ = tokio::time::timeout(timeouts.cancel_grace, &mut handle).await;
            clear_claim(last_publish);
            warn!(
                timeout_secs = timeouts.timeout.as_secs(),
                "automatic post-merge Cargo target seed hydration timed out; step result preserved"
            );
            Some(SeedHydrationReport {
                outcome: SeedHydrationOutcome::Skipped,
                duration_ms,
            })
        }
    }
}

/// Trusted helper that atomically snapshots `src_target_dir` into an immutable generation under
/// `<seed_root>/<repo_scope>/.generations/` and swaps `<seed_root>/<repo_scope>/<toolchain_fingerprint>`
/// via an atomic relative symlink while retaining recent generations for live OverlayFS mounts.
pub fn publish_cargo_target_seed(
    src_target_dir: &Path,
    seed_root: &Path,
    repo_id: &str,
    toolchain_fingerprint: &str,
) -> std::io::Result<PathBuf> {
    publish_cargo_target_seed_with_options(
        src_target_dir,
        seed_root,
        repo_id,
        toolchain_fingerprint,
        std::time::Duration::ZERO,
        0,
    )?
    .ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "seed publish skipped due to lock, interval, or disk space guard",
        )
    })
}

/// Variant of [`publish_cargo_target_seed`] that acquires a cross-process non-blocking lock,
/// honors a shared `.last-publish-<fingerprint>` mtime interval, reaps stale `.staging-*` dirs,
/// and enforces minimum free disk space before copying. Returns `Ok(None)` when skipped.
pub fn publish_cargo_target_seed_with_options(
    src_target_dir: &Path,
    seed_root: &Path,
    repo_id: &str,
    toolchain_fingerprint: &str,
    min_interval: std::time::Duration,
    min_free_bytes: u64,
) -> std::io::Result<Option<PathBuf>> {
    publish_cargo_target_seed_with_options_and_cancel(
        src_target_dir,
        seed_root,
        repo_id,
        toolchain_fingerprint,
        min_interval,
        min_free_bytes,
        None,
    )
}

pub(super) fn publish_cargo_target_seed_with_options_and_cancel(
    src_target_dir: &Path,
    seed_root: &Path,
    repo_id: &str,
    toolchain_fingerprint: &str,
    min_interval: std::time::Duration,
    min_free_bytes: u64,
    cancel: Option<&AtomicBool>,
) -> std::io::Result<Option<PathBuf>> {
    if repo_id.trim().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "repo_id must not be empty",
        ));
    }
    if !is_safe_seed_segment(toolchain_fingerprint) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid toolchain_fingerprint segment",
        ));
    }
    let canon_src = std::fs::canonicalize(src_target_dir)?;
    if !canon_src.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "src_target_dir must be a directory",
        ));
    }
    verify_seed_tree_confined(&canon_src, None)?;

    let repo_scope = derive_repo_scope_for_id(repo_id.trim());
    let repo_dir = seed_root.join(&repo_scope);
    std::fs::create_dir_all(&repo_dir)?;

    if !has_sufficient_seed_disk_space(seed_root, min_free_bytes) {
        return Ok(None);
    }

    #[cfg(unix)]
    {
        let lock_path = repo_dir.join(".publish.lock");
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Ok(None),
            Err(std::fs::TryLockError::Error(err)) => return Err(err),
        }

        let marker_path = repo_dir.join(format!(".last-publish-{toolchain_fingerprint}"));
        if is_marker_file_fresh(&marker_path, min_interval) {
            let _ = lock_file.unlock();
            return Ok(None);
        }

        let gens_dir = repo_dir.join(SEED_GENERATIONS_DIR);
        std::fs::create_dir_all(&gens_dir)?;
        reap_stale_staging_dirs(&gens_dir, STALE_STAGING_MAX_AGE);

        let staging_dir = tempfile::Builder::new()
            .prefix(".staging-")
            .tempdir_in(&gens_dir)?;
        copy_seed_tree(&canon_src, &canon_src, staging_dir.path(), 0, cancel)?;

        let gen_name = next_seed_generation_name(toolchain_fingerprint);
        let gen_dir = gens_dir.join(&gen_name);
        let staged_path = staging_dir.keep();
        if let Err(err) = std::fs::rename(&staged_path, &gen_dir) {
            let _ = std::fs::remove_dir_all(&staged_path);
            let _ = lock_file.unlock();
            return Err(err);
        }

        let tmp_link = repo_dir.join(format!(
            ".link-{toolchain_fingerprint}-{}",
            ulid::Ulid::generate()
        ));
        let rel_target = Path::new(SEED_GENERATIONS_DIR).join(&gen_name);
        if let Err(err) = std::os::unix::fs::symlink(&rel_target, &tmp_link) {
            ensure_tree_owner_writable(&gen_dir);
            let _ = std::fs::remove_dir_all(&gen_dir);
            let _ = lock_file.unlock();
            return Err(err);
        }

        let final_link = repo_dir.join(toolchain_fingerprint);
        let legacy_backup =
            if std::fs::symlink_metadata(&final_link).is_ok_and(|m| m.file_type().is_dir()) {
                let backup_name = format!(
                    "{toolchain_fingerprint}-00000000000000000000-legacy-{}",
                    ulid::Ulid::generate()
                );
                let backup_path = gens_dir.join(backup_name);
                std::fs::rename(&final_link, &backup_path)?;
                Some(backup_path)
            } else {
                None
            };

        if let Err(err) = std::fs::rename(&tmp_link, &final_link) {
            if let Some(backup_path) = legacy_backup {
                let _ = std::fs::rename(&backup_path, &final_link);
            }
            let _ = std::fs::remove_file(&tmp_link);
            ensure_tree_owner_writable(&gen_dir);
            let _ = std::fs::remove_dir_all(&gen_dir);
            let _ = lock_file.unlock();
            return Err(err);
        }

        let _ = std::fs::write(&marker_path, b"published\n");
        prune_old_seed_generations(&gens_dir, toolchain_fingerprint, &gen_name);
        let _ = lock_file.unlock();
        Ok(Some(final_link))
    }

    #[cfg(not(unix))]
    {
        let staging_dir = tempfile::Builder::new()
            .prefix(".staging-")
            .tempdir_in(&repo_dir)?;
        copy_seed_tree(&canon_src, &canon_src, staging_dir.path(), 0, cancel)?;

        let final_dir = repo_dir.join(toolchain_fingerprint);
        let backup_dir = repo_dir.join(format!(
            ".old-{}-{}",
            toolchain_fingerprint,
            ulid::Ulid::generate()
        ));
        let staged_path = staging_dir.keep();
        let had_existing = std::fs::symlink_metadata(&final_dir).is_ok();
        if had_existing {
            std::fs::rename(&final_dir, &backup_dir)?;
        }
        if let Err(err) = std::fs::rename(&staged_path, &final_dir) {
            if had_existing {
                let _ = std::fs::rename(&backup_dir, &final_dir);
            }
            let _ = std::fs::remove_dir_all(&staged_path);
            return Err(err);
        }
        if had_existing {
            let _ = std::fs::remove_dir_all(&backup_dir);
        }
        Ok(Some(final_dir))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalIsolatedRunner;
    use crate::{SandboxRunner, StepDispatchContext};
    use std::collections::BTreeMap;
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, IsolationTier,
        ResourceLimits, Stage, StepSpec,
    };

    static SEED_PUBLISH_TEST_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

    fn mk_step(id: &str, cmd: Vec<&str>) -> StepSpec {
        StepSpec {
            id: id.into(),
            name: None,
            stage: Stage::PrePr,
            command: cmd.into_iter().map(String::from).collect(),
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: BTreeMap::new(),
            cache_policy: CachePolicy::Disabled,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits::default(),
            distiller: DistillerKind::Auto,
            isolation: IsolationTier::Auto,
            concurrency_group: None,
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            services: vec![],
            schedule: None,
        }
    }

    #[cfg(unix)]
    fn set_tree_writable(dir: &Path, writable: bool) {
        use std::os::unix::fs::PermissionsExt;
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if writable {
                    let mut p = std::fs::metadata(&path).unwrap().permissions();
                    p.set_mode(p.mode() | 0o700);
                    std::fs::set_permissions(&path, p).unwrap();
                }
                set_tree_writable(&path, writable);
                if !writable {
                    let mut p = std::fs::metadata(&path).unwrap().permissions();
                    p.set_mode(0o555);
                    std::fs::set_permissions(&path, p).unwrap();
                }
            } else if meta.is_file() {
                let mut p = std::fs::metadata(&path).unwrap().permissions();
                p.set_mode(if writable { 0o644 } else { 0o444 });
                std::fs::set_permissions(&path, p).unwrap();
            }
        }
        let mut root_p = std::fs::metadata(dir).unwrap().permissions();
        root_p.set_mode(if writable { 0o755 } else { 0o555 });
        std::fs::set_permissions(dir, root_p).unwrap();
    }

    #[test]
    fn fingerprint_and_mode_parsing_are_deterministic_and_strict() {
        let fp1 =
            compute_rustc_toolchain_fingerprint("rustc 1.98.0\nhost: x86_64-unknown-linux-gnu\n");
        let fp2 =
            compute_rustc_toolchain_fingerprint("  rustc 1.98.0\nhost: x86_64-unknown-linux-gnu  ");
        assert_eq!(fp1, fp2);
        assert!(fp1.starts_with("rustc-"));
        assert_eq!(fp1.len(), "rustc-".len() + 16);

        assert_eq!(
            CargoTargetSeedMode::parse_str("auto"),
            Some(CargoTargetSeedMode::Auto)
        );
        assert_eq!(
            CargoTargetSeedMode::parse_str("OVERLAY"),
            Some(CargoTargetSeedMode::OverlayOnly)
        );
        assert_eq!(
            CargoTargetSeedMode::parse_str("copy"),
            Some(CargoTargetSeedMode::CopyOnly)
        );
        assert_eq!(CargoTargetSeedMode::parse_str("bogus"), None);
        assert_eq!(CargoTargetSeedMode::Auto.as_str(), "auto");
        assert_eq!(CargoTargetSeedMode::OverlayOnly.as_str(), "overlay");
        assert_eq!(CargoTargetSeedMode::CopyOnly.as_str(), "copy");

        assert_eq!(CargoTargetSeedOutcome::Disabled.as_str(), "disabled");
        assert_eq!(
            CargoTargetSeedOutcome::AlreadySeeded.as_str(),
            "already_seeded"
        );
        assert_eq!(CargoTargetSeedOutcome::HitOverlay.as_str(), "hit_overlay");
        assert_eq!(CargoTargetSeedOutcome::HitCopy.as_str(), "hit_copy");
        assert_eq!(CargoTargetSeedOutcome::Miss.as_str(), "miss");
        assert_eq!(
            CargoTargetSeedOutcome::SkippedTooLarge.as_str(),
            "skipped_too_large"
        );
        assert_eq!(CargoTargetSeedOutcome::Error.as_str(), "error");

        let local_fp = detect_local_rustc_toolchain_fingerprint()
            .expect("rustc must be available in test environment");
        assert!(local_fp.starts_with("rustc-"));
        assert_eq!(local_fp.len(), "rustc-".len() + 16);
        assert!(
            local_fp
                .strip_prefix("rustc-")
                .unwrap()
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        );
    }

    #[tokio::test]
    async fn issue_246_seed_immutability_cross_repo_toolchain_symlink_size_and_reuse() {
        let tmp = tempfile::tempdir().unwrap();
        let src_target = tmp.path().join("src-target");
        let seed_root = tmp.path().join("seed-root");
        let worker_target = tmp.path().join("worker-target");
        std::fs::create_dir_all(src_target.join("debug/deps")).unwrap();
        std::fs::create_dir_all(src_target.join("debug/incremental/foo")).unwrap();
        std::fs::write(
            src_target.join("debug/deps/libdep.rlib"),
            b"trusted-rlib-bytes",
        )
        .unwrap();
        std::fs::write(src_target.join("debug/incremental/foo/state"), b"skip-me").unwrap();
        std::fs::write(src_target.join("debug/.cargo-lock"), b"").unwrap();
        std::fs::write(src_target.join(SEEDED_MARKER_FILENAME), b"skip-marker").unwrap();

        let fp_a = compute_rustc_toolchain_fingerprint("rustc 1.98.0-a");
        let fp_b = compute_rustc_toolchain_fingerprint("rustc 1.98.0-b");
        let published =
            publish_cargo_target_seed(&src_target, &seed_root, "fike/repo-a", &fp_a).unwrap();
        assert!(published.join("debug/deps/libdep.rlib").exists());
        assert!(!published.join("debug/incremental").exists());
        assert!(!published.join("debug/.cargo-lock").exists());
        assert!(!published.join(SEEDED_MARKER_FILENAME).exists());

        // Atomic replace preserves new content
        std::fs::write(
            src_target.join("debug/deps/libdep.rlib"),
            b"trusted-rlib-v2",
        )
        .unwrap();
        let published2 =
            publish_cargo_target_seed(&src_target, &seed_root, "fike/repo-a", &fp_a).unwrap();
        assert_eq!(published, published2);
        let original_seed_bytes = std::fs::read(published2.join("debug/deps/libdep.rlib")).unwrap();
        assert_eq!(original_seed_bytes, b"trusted-rlib-v2");

        // 1. Immutability test with read-only seed permissions (copy mode).
        #[cfg(unix)]
        set_tree_writable(&seed_root, false);

        let mut extra = BTreeMap::new();
        extra.insert(
            "CARGO_TARGET_DIR".into(),
            worker_target.to_string_lossy().into_owned(),
        );
        let runner_copy = LocalIsolatedRunner::with_extra_env(extra.clone())
            .with_cargo_target_seed(CargoTargetSeedConfig {
                seed_root: seed_root.clone(),
                mode: CargoTargetSeedMode::CopyOnly,
                max_copy_bytes: 1024 * 1024,
                toolchain_fingerprint: fp_a.clone(),
            });
        let ws = tempfile::tempdir().unwrap();
        let ctx_a = StepDispatchContext {
            repo_id: "fike/repo-a".into(),
            ..Default::default()
        };
        let mutate_cmd = vec![
            "sh",
            "-c",
            "test -f \"$CARGO_TARGET_DIR/debug/deps/libdep.rlib\" && printf 'tampered' > \"$CARGO_TARGET_DIR/debug/deps/libdep.rlib\" && printf 'new' > \"$CARGO_TARGET_DIR/debug/new.bin\"",
        ];
        let out1 = runner_copy
            .execute_step_with_context(ws.path(), &mk_step("mut", mutate_cmd), &ctx_a)
            .await
            .unwrap();
        assert_eq!(
            out1.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        assert_eq!(out1.compile_cache_seed_outcome.as_deref(), Some("hit_copy"));
        assert_eq!(
            std::fs::read(published2.join("debug/deps/libdep.rlib")).unwrap(),
            b"trusted-rlib-v2"
        );
        assert!(!published2.join("debug/new.bin").exists());

        // 2. Second step reuses the already-seeded slot without recopying.
        let out2 = runner_copy
            .execute_step_with_context(ws.path(), &mk_step("reuse", vec!["true"]), &ctx_a)
            .await
            .unwrap();
        assert_eq!(out2.exit_code, 0);
        assert_eq!(
            out2.compile_cache_seed_outcome.as_deref(),
            Some("already_seeded")
        );
        assert_eq!(out2.compile_cache_seed_ms, 0);

        // 3. Cross-repo and adversarial repo_id isolation -> miss, marker not visible.
        for bad_repo in ["fike/repo-b", "../fike/repo-a"] {
            let ctx_other = StepDispatchContext {
                repo_id: bad_repo.into(),
                ..Default::default()
            };
            let out_other = runner_copy
                .execute_step_with_context(
                    ws.path(),
                    &mk_step(
                        "cross",
                        vec![
                            "sh",
                            "-c",
                            "test ! -e \"$CARGO_TARGET_DIR/debug/deps/libdep.rlib\"",
                        ],
                    ),
                    &ctx_other,
                )
                .await
                .unwrap();
            assert_eq!(out_other.exit_code, 0);
            assert_eq!(
                out_other.compile_cache_seed_outcome.as_deref(),
                Some("miss")
            );
        }

        // 4. Toolchain mismatch -> miss.
        let worker_fp_b = tmp.path().join("worker-fp-b");
        let mut extra_fp_b = BTreeMap::new();
        extra_fp_b.insert(
            "CARGO_TARGET_DIR".into(),
            worker_fp_b.to_string_lossy().into_owned(),
        );
        let runner_fp_b = LocalIsolatedRunner::with_extra_env(extra_fp_b).with_cargo_target_seed(
            CargoTargetSeedConfig {
                seed_root: seed_root.clone(),
                mode: CargoTargetSeedMode::CopyOnly,
                max_copy_bytes: 1024 * 1024,
                toolchain_fingerprint: fp_b,
            },
        );
        let out_fp_b = runner_fp_b
            .execute_step_with_context(ws.path(), &mk_step("fp-b", vec!["true"]), &ctx_a)
            .await
            .unwrap();
        assert_eq!(out_fp_b.compile_cache_seed_outcome.as_deref(), Some("miss"));

        // 5. Size cap guard -> skipped_too_large.
        let worker_small = tmp.path().join("worker-small");
        let mut extra_small = BTreeMap::new();
        extra_small.insert(
            "CARGO_TARGET_DIR".into(),
            worker_small.to_string_lossy().into_owned(),
        );
        let runner_tiny = LocalIsolatedRunner::with_extra_env(extra_small).with_cargo_target_seed(
            CargoTargetSeedConfig {
                seed_root: seed_root.clone(),
                mode: CargoTargetSeedMode::CopyOnly,
                max_copy_bytes: 4,
                toolchain_fingerprint: fp_a.clone(),
            },
        );
        let out_tiny = runner_tiny
            .execute_step_with_context(ws.path(), &mk_step("tiny", vec!["true"]), &ctx_a)
            .await
            .unwrap();
        assert_eq!(
            out_tiny.compile_cache_seed_outcome.as_deref(),
            Some("skipped_too_large")
        );

        #[cfg(unix)]
        set_tree_writable(&seed_root, true);

        // 6. Symlink escape inside seed dir rejected cleanly (error, cold fallback).
        let outside_secret = tmp.path().join("outside-secret.txt");
        std::fs::write(&outside_secret, b"top-secret").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_secret, published2.join("debug/escape.link"))
                .unwrap();
            let worker_esc = tmp.path().join("worker-esc");
            let mut extra_esc = BTreeMap::new();
            extra_esc.insert(
                "CARGO_TARGET_DIR".into(),
                worker_esc.to_string_lossy().into_owned(),
            );
            let runner_esc = LocalIsolatedRunner::with_extra_env(extra_esc).with_cargo_target_seed(
                CargoTargetSeedConfig {
                    seed_root: seed_root.clone(),
                    mode: CargoTargetSeedMode::CopyOnly,
                    max_copy_bytes: 1024 * 1024,
                    toolchain_fingerprint: fp_a.clone(),
                },
            );
            let out_esc = runner_esc
                .execute_step_with_context(ws.path(), &mk_step("esc", vec!["true"]), &ctx_a)
                .await
                .unwrap();
            assert_eq!(out_esc.compile_cache_seed_outcome.as_deref(), Some("error"));
            std::fs::remove_file(published2.join("debug/escape.link")).unwrap();
        }

        // 7. Reject path-traversal segments in resolve_confined_seed_dir and publish_cargo_target_seed.
        assert!(resolve_confined_seed_dir(&seed_root, "../etc", &fp_a).is_err());
        assert!(resolve_confined_seed_dir(&seed_root, "ok", "rustc/../bad").is_err());
        assert!(
            resolve_confined_seed_dir(&tmp.path().join("no-such-root"), "ok", &fp_a)
                .unwrap()
                .is_none()
        );
        assert!(
            resolve_confined_seed_dir(&seed_root, "repo-missing", &fp_a)
                .unwrap()
                .is_none()
        );
        assert!(publish_cargo_target_seed(&src_target, &seed_root, "", &fp_a).is_err());
        assert!(publish_cargo_target_seed(&src_target, &seed_root, "a/b", "../bad").is_err());

        // Candidate is a regular file instead of directory -> PermissionDenied.
        let file_repo_dir = seed_root.join("repo_file");
        std::fs::create_dir_all(&file_repo_dir).unwrap();
        std::fs::write(file_repo_dir.join(&fp_a), b"not-a-dir").unwrap();
        assert_eq!(
            resolve_confined_seed_dir(&seed_root, "repo_file", &fp_a)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );

        // Candidate symlink escaping seed_root -> PermissionDenied.
        #[cfg(unix)]
        {
            let outside_dir = tmp.path().join("outside-seed-dir");
            std::fs::create_dir_all(&outside_dir).unwrap();
            let esc_repo_dir = seed_root.join("repo_sym_esc");
            std::fs::create_dir_all(&esc_repo_dir).unwrap();
            std::os::unix::fs::symlink(&outside_dir, esc_repo_dir.join(&fp_a)).unwrap();
            assert_eq!(
                resolve_confined_seed_dir(&seed_root, "repo_sym_esc", &fp_a)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }

        // publish_cargo_target_seed rejects regular file source and escaping symlink inside source.
        assert!(
            publish_cargo_target_seed(&outside_secret, &seed_root, "fike/bad-file", &fp_a).is_err()
        );
        #[cfg(unix)]
        {
            let bad_src = tmp.path().join("bad-src");
            std::fs::create_dir_all(&bad_src).unwrap();
            std::os::unix::fs::symlink(&outside_secret, bad_src.join("escape.link")).unwrap();
            assert!(
                publish_cargo_target_seed(&bad_src, &seed_root, "fike/bad-sym", &fp_a).is_err()
            );
        }
    }

    #[test]
    fn issue_246_stage_seed_boundaries_symlinks_overwrite_and_overlay_modes() {
        let tmp = tempfile::tempdir().unwrap();
        let src_target = tmp.path().join("src");
        let seed_root = tmp.path().join("seeds");
        std::fs::create_dir_all(src_target.join("debug/deps")).unwrap();
        std::fs::write(src_target.join("debug/deps/a.rlib"), b"123456").unwrap(); // 6 bytes
        #[cfg(unix)]
        std::os::unix::fs::symlink("a.rlib", src_target.join("debug/deps/a_link.rlib")).unwrap();

        let fp = compute_rustc_toolchain_fingerprint("rustc 1.98.0-edge");
        let published =
            publish_cargo_target_seed(&src_target, &seed_root, "fike/edge", &fp).unwrap();
        let repo_scope = derive_repo_scope_for_id("fike/edge");

        #[cfg(unix)]
        {
            let link_meta =
                std::fs::symlink_metadata(published.join("debug/deps/a_link.rlib")).unwrap();
            assert!(link_meta.file_type().is_symlink());
            assert_eq!(
                std::fs::read_link(published.join("debug/deps/a_link.rlib")).unwrap(),
                PathBuf::from("a.rlib")
            );
        }

        // Exact max_copy_bytes boundary: 6 succeeds (hit_copy), 5 skips (skipped_too_large).
        let slot_eq = tmp.path().join("slot-eq");
        let overlays = Mutex::new(HashMap::new());
        let cfg_eq = CargoTargetSeedConfig {
            seed_root: seed_root.clone(),
            mode: CargoTargetSeedMode::CopyOnly,
            max_copy_bytes: 6,
            toolchain_fingerprint: fp.clone(),
        };
        let (target_eq, rep_eq) = stage_seed_into_slot(&slot_eq, &cfg_eq, &repo_scope, &overlays);
        assert_eq!(target_eq, slot_eq);
        assert_eq!(rep_eq.outcome, CargoTargetSeedOutcome::HitCopy);

        // Overwriting an existing read-only file in destination succeeds.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dst_file = slot_eq.join("debug/deps/a.rlib");
            std::fs::remove_file(seeded_marker_path_for_slot(&slot_eq).unwrap()).unwrap();
            let mut p = std::fs::metadata(&dst_file).unwrap().permissions();
            p.set_mode(0o444);
            std::fs::set_permissions(&dst_file, p).unwrap();
            let (_, rep_ovw) = stage_seed_into_slot(&slot_eq, &cfg_eq, &repo_scope, &overlays);
            assert_eq!(rep_ovw.outcome, CargoTargetSeedOutcome::HitCopy);

            // External seeded marker survives deletion inside slot_dir.
            let _ = std::fs::remove_file(&dst_file);
            let (_, rep_still_seeded) =
                stage_seed_into_slot(&slot_eq, &cfg_eq, &repo_scope, &overlays);
            assert_eq!(
                rep_still_seeded.outcome,
                CargoTargetSeedOutcome::AlreadySeeded
            );

            // Pre-planted symlink inside slot_dir must NOT overwrite or chmod outside target.
            let outside_file = tmp.path().join("outside-victim.txt");
            std::fs::write(&outside_file, b"untouched").unwrap();
            let mut op = std::fs::metadata(&outside_file).unwrap().permissions();
            op.set_mode(0o444);
            std::fs::set_permissions(&outside_file, op).unwrap();
            let attack_slot = tmp.path().join("slot-attack");
            std::fs::create_dir_all(attack_slot.join("debug/deps")).unwrap();
            std::os::unix::fs::symlink(&outside_file, attack_slot.join("debug/deps/a.rlib"))
                .unwrap();
            let (_, rep_atk) = stage_seed_into_slot(&attack_slot, &cfg_eq, &repo_scope, &overlays);
            assert_eq!(rep_atk.outcome, CargoTargetSeedOutcome::HitCopy);
            assert_eq!(std::fs::read(&outside_file).unwrap(), b"untouched");
            assert_eq!(
                std::fs::metadata(&outside_file)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o444
            );
            assert!(
                !std::fs::symlink_metadata(attack_slot.join("debug/deps/a.rlib"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );

            // Pre-planted symlink at .overlay or slot_dir itself is rejected.
            let ovl_atk_slot = tmp.path().join("slot-ovl-atk");
            std::fs::create_dir_all(&ovl_atk_slot).unwrap();
            let outside_dir = tmp.path().join("outside-dir");
            std::fs::create_dir_all(&outside_dir).unwrap();
            std::os::unix::fs::symlink(&outside_dir, ovl_atk_slot.join(OVERLAY_SUBDIR)).unwrap();
            let cfg_ovl = CargoTargetSeedConfig {
                seed_root: seed_root.clone(),
                mode: CargoTargetSeedMode::OverlayOnly,
                max_copy_bytes: 6,
                toolchain_fingerprint: fp.clone(),
            };
            let (_, rep_ovl_atk) =
                stage_seed_into_slot(&ovl_atk_slot, &cfg_ovl, &repo_scope, &overlays);
            assert_eq!(rep_ovl_atk.outcome, CargoTargetSeedOutcome::Error);

            let slot_link = tmp.path().join("slot-symlink");
            std::os::unix::fs::symlink(&outside_dir, &slot_link).unwrap();
            let (_, rep_slot_link) =
                stage_seed_into_slot(&slot_link, &cfg_eq, &repo_scope, &overlays);
            assert_eq!(rep_slot_link.outcome, CargoTargetSeedOutcome::Error);

            // ensure_owner_writable refuses symlinks directly.
            let link_target_ro = tmp.path().join("link-ro.txt");
            std::fs::write(&link_target_ro, b"ro").unwrap();
            let mut lp = std::fs::metadata(&link_target_ro).unwrap().permissions();
            lp.set_mode(0o444);
            std::fs::set_permissions(&link_target_ro, lp).unwrap();
            let link_path = tmp.path().join("ro.link");
            std::os::unix::fs::symlink(&link_target_ro, &link_path).unwrap();
            assert!(ensure_owner_writable(&link_path, false).is_err());
            assert_eq!(
                std::fs::metadata(&link_target_ro)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o444
            );

            // cap-std owner-writable helpers promote 0o555 dir -> 0o755 and 0o444 file -> 0o644.
            let ro_dir = tmp.path().join("ro-cap-dir");
            std::fs::create_dir_all(&ro_dir).unwrap();
            let ro_file = ro_dir.join("ro.bin");
            std::fs::write(&ro_file, b"ro").unwrap();
            std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let cap_ro_dir =
                cap_std::fs::Dir::open_ambient_dir(&ro_dir, cap_std::ambient_authority()).unwrap();
            ensure_cap_dir_owner_writable(&cap_ro_dir).unwrap();
            assert_eq!(
                std::fs::metadata(&ro_dir).unwrap().permissions().mode() & 0o777,
                0o755
            );
            let cap_ro_file = cap_ro_dir.open("ro.bin").unwrap();
            ensure_cap_file_owner_writable(&cap_ro_file).unwrap();
            assert_eq!(
                std::fs::metadata(&ro_file).unwrap().permissions().mode() & 0o777,
                0o644
            );

            // handle_create_dir_result swallows AlreadyExists and propagates other errors.
            assert!(handle_create_dir_result(Ok(())).is_ok());
            assert!(
                handle_create_dir_result(Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "exists"
                )))
                .is_ok()
            );
            assert!(
                handle_create_dir_result(Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied"
                )))
                .is_err()
            );

            // copy_seed_tree rejects symlink, regular file, and ENOTDIR parent destinations.
            assert_eq!(
                copy_seed_tree(&published, &published, &slot_link, 0, None)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
            assert!(!outside_dir.join("debug").exists());
            assert_eq!(
                copy_seed_tree(&published, &published, &outside_file, 0, None)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
            assert!(
                copy_seed_tree(&published, &published, &outside_file.join("child"), 0, None)
                    .is_err()
            );

            // Real directory at .overlay passes validation in Auto mode (unlike regular file or symlink).
            let ovl_file_slot = tmp.path().join("slot-ovl-file");
            std::fs::create_dir_all(&ovl_file_slot).unwrap();
            std::fs::write(ovl_file_slot.join(OVERLAY_SUBDIR), b"not-a-dir").unwrap();
            let (_, rep_ovl_file) =
                stage_seed_into_slot(&ovl_file_slot, &cfg_ovl, &repo_scope, &overlays);
            assert_eq!(rep_ovl_file.outcome, CargoTargetSeedOutcome::Error);

            let ovl_real_dir_slot = tmp.path().join("slot-ovl-real-dir");
            std::fs::create_dir_all(ovl_real_dir_slot.join(OVERLAY_SUBDIR)).unwrap();
            let cfg_auto = CargoTargetSeedConfig {
                seed_root: seed_root.clone(),
                mode: CargoTargetSeedMode::Auto,
                max_copy_bytes: 6,
                toolchain_fingerprint: fp.clone(),
            };
            let (_, rep_ovl_real) =
                stage_seed_into_slot(&ovl_real_dir_slot, &cfg_auto, &repo_scope, &overlays);
            assert!(
                matches!(
                    rep_ovl_real.outcome,
                    CargoTargetSeedOutcome::HitOverlay | CargoTargetSeedOutcome::HitCopy
                ),
                "unexpected outcome for valid .overlay dir: {:?}",
                rep_ovl_real.outcome
            );
        }

        let slot_lt = tmp.path().join("slot-lt");
        let cfg_lt = CargoTargetSeedConfig {
            seed_root: seed_root.clone(),
            mode: CargoTargetSeedMode::CopyOnly,
            max_copy_bytes: 5,
            toolchain_fingerprint: fp.clone(),
        };
        let (_, rep_lt) = stage_seed_into_slot(&slot_lt, &cfg_lt, &repo_scope, &overlays);
        assert_eq!(rep_lt.outcome, CargoTargetSeedOutcome::SkippedTooLarge);

        // Broken internal symlink is rejected with Error in both CopyOnly and OverlayOnly modes.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("missing.rlib", published.join("debug/deps/broken.link"))
                .unwrap();
            let slot_broken = tmp.path().join("slot-broken");
            let cfg_ov = CargoTargetSeedConfig {
                seed_root: seed_root.clone(),
                mode: CargoTargetSeedMode::OverlayOnly,
                max_copy_bytes: 1024,
                toolchain_fingerprint: fp.clone(),
            };
            let (_, rep_ov_err) =
                stage_seed_into_slot(&slot_broken, &cfg_ov, &repo_scope, &overlays);
            assert_eq!(rep_ov_err.outcome, CargoTargetSeedOutcome::Error);
            std::fs::remove_file(published.join("debug/deps/broken.link")).unwrap();
        }

        // Auto mode either mounts OverlayFS (hit_overlay + already_seeded) or falls back cleanly to hit_copy.
        let slot_auto = tmp.path().join("slot-auto");
        let cfg_auto = CargoTargetSeedConfig {
            seed_root: seed_root.clone(),
            mode: CargoTargetSeedMode::Auto,
            max_copy_bytes: 1024,
            toolchain_fingerprint: fp.clone(),
        };
        let (target_auto, rep_auto) =
            stage_seed_into_slot(&slot_auto, &cfg_auto, &repo_scope, &overlays);
        assert!(
            matches!(
                rep_auto.outcome,
                CargoTargetSeedOutcome::HitOverlay | CargoTargetSeedOutcome::HitCopy
            ),
            "unexpected auto outcome: {:?}",
            rep_auto.outcome
        );
        let (target_auto2, rep_auto2) =
            stage_seed_into_slot(&slot_auto, &cfg_auto, &repo_scope, &overlays);
        assert_eq!(target_auto2, target_auto);
        assert_eq!(rep_auto2.outcome, CargoTargetSeedOutcome::AlreadySeeded);

        // Invalid repo_scope segment returns Error.
        let (_, rep_bad_seg) = stage_seed_into_slot(
            &tmp.path().join("slot-bad-seg"),
            &cfg_auto,
            "../evil",
            &overlays,
        );
        assert_eq!(rep_bad_seg.outcome, CargoTargetSeedOutcome::Error);

        // OverlayOnly with comma in slot path cannot mount -> Error (never silently copies).
        let slot_comma = tmp.path().join("slot,invalid");
        let cfg_ov_only = CargoTargetSeedConfig {
            seed_root,
            mode: CargoTargetSeedMode::OverlayOnly,
            max_copy_bytes: 1024,
            toolchain_fingerprint: fp,
        };
        let (_, rep_ov_comma) =
            stage_seed_into_slot(&slot_comma, &cfg_ov_only, &repo_scope, &overlays);
        assert_eq!(rep_ov_comma.outcome, CargoTargetSeedOutcome::Error);
    }

    #[tokio::test]
    async fn issue_246_hydrate_script_matches_hashes_and_feeds_runner() {
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/scripts/hydrate-cargo-target-seed.sh");
        let tmp = tempfile::tempdir().unwrap();
        let src_target = tmp.path().join("src-target");
        let seed_root = tmp.path().join("seed-root");
        let worker_target = tmp.path().join("worker-target");
        std::fs::create_dir_all(src_target.join("debug/deps")).unwrap();
        std::fs::create_dir_all(src_target.join("debug/incremental/x")).unwrap();
        std::fs::create_dir_all(src_target.join("mutants.out")).unwrap();
        std::fs::create_dir_all(src_target.join("mutants.out.old")).unwrap();
        std::fs::create_dir_all(src_target.join("doc")).unwrap();
        std::fs::create_dir_all(src_target.join("tmp")).unwrap();
        std::fs::write(src_target.join("debug/deps/libh.rlib"), b"hydrated-bytes").unwrap();
        std::fs::write(src_target.join("debug/incremental/x/skip"), b"nope").unwrap();
        std::fs::write(src_target.join("debug/.cargo-lock"), b"").unwrap();
        std::fs::write(src_target.join("mutants.out/x"), b"skip").unwrap();
        std::fs::write(src_target.join("mutants.out.old/x"), b"skip").unwrap();
        std::fs::write(src_target.join("doc/x"), b"skip").unwrap();
        std::fs::write(src_target.join("tmp/x"), b"skip").unwrap();
        std::fs::write(src_target.join(SEEDED_MARKER_FILENAME), b"skip").unwrap();

        let rustc_text = "rustc 1.98.0-hydrate\nhost: x86_64-unknown-linux-gnu\n";
        let repo_scope = derive_repo_scope_for_id("fike/hydrate-test");
        let toolchain_fp = compute_rustc_toolchain_fingerprint(rustc_text);
        assert_eq!(repo_scope, "repo-f9ab72bdb3573803042c3b844dab20b9");
        assert_eq!(toolchain_fp, "rustc-7fdd73ae287c80ae");
        let expected_path = seed_root.join(&repo_scope).join(&toolchain_fp);

        // Sumex CI's filtered `test-unit` manifest omits `deploy/scripts/**`; fall back to
        // `publish_cargo_target_seed` in that environment while still running full script
        // parity and symlink checks whenever the script is present.
        let ran_script = script.exists();
        if ran_script {
            let print_out = Command::new(&script)
                .args([
                    "--repo",
                    "fike/hydrate-test",
                    "--seed-root",
                    seed_root.to_str().unwrap(),
                    "--rustc-version-text",
                    rustc_text,
                    "--print-target-path",
                ])
                .output()
                .expect("run hydrate-cargo-target-seed.sh --print-target-path");
            assert!(
                print_out.status.success(),
                "stderr: {}",
                String::from_utf8_lossy(&print_out.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&print_out.stdout).trim(),
                expected_path.to_str().unwrap()
            );

            let hyd_out = Command::new(&script)
                .args([
                    "--repo",
                    "fike/hydrate-test",
                    "--src",
                    src_target.to_str().unwrap(),
                    "--seed-root",
                    seed_root.to_str().unwrap(),
                    "--rustc-version-text",
                    rustc_text,
                ])
                .output()
                .expect("run hydrate-cargo-target-seed.sh");
            assert!(
                hyd_out.status.success(),
                "stderr: {}",
                String::from_utf8_lossy(&hyd_out.stderr)
            );
            assert!(expected_path.join("debug/deps/libh.rlib").exists());
            assert!(!expected_path.join("debug/incremental").exists());
            assert!(!expected_path.join("debug/.cargo-lock").exists());
            assert!(!expected_path.join("mutants.out").exists());
            assert!(!expected_path.join("mutants.out.old").exists());
            assert!(!expected_path.join("doc").exists());
            assert!(!expected_path.join("tmp").exists());
            assert!(!expected_path.join(SEEDED_MARKER_FILENAME).exists());

            // Atomic re-hydration replaces the read-only seed cleanly.
            std::fs::write(src_target.join("debug/deps/libh.rlib"), b"hydrated-v2").unwrap();
            let hyd_out2 = Command::new(&script)
                .args([
                    "--repo",
                    "fike/hydrate-test",
                    "--src",
                    src_target.to_str().unwrap(),
                    "--seed-root",
                    seed_root.to_str().unwrap(),
                    "--rustc-version-text",
                    rustc_text,
                ])
                .output()
                .expect("re-run hydrate-cargo-target-seed.sh");
            assert!(
                hyd_out2.status.success(),
                "stderr: {}",
                String::from_utf8_lossy(&hyd_out2.stderr)
            );
        } else {
            std::fs::write(src_target.join("debug/deps/libh.rlib"), b"hydrated-v2").unwrap();
            publish_cargo_target_seed(&src_target, &seed_root, "fike/hydrate-test", &toolchain_fp)
                .unwrap();
        }

        // LocalIsolatedRunner consumes the hydrated seed cleanly.
        let mut extra = BTreeMap::new();
        extra.insert(
            "CARGO_TARGET_DIR".into(),
            worker_target.to_string_lossy().into_owned(),
        );
        let runner = LocalIsolatedRunner::with_extra_env(extra).with_cargo_target_seed(
            CargoTargetSeedConfig {
                seed_root: seed_root.clone(),
                mode: CargoTargetSeedMode::CopyOnly,
                max_copy_bytes: 1024 * 1024,
                toolchain_fingerprint: toolchain_fp,
            },
        );
        let ws = tempfile::tempdir().unwrap();
        let ctx = StepDispatchContext {
            repo_id: "fike/hydrate-test".into(),
            ..Default::default()
        };
        let out = runner
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "check",
                    vec![
                        "sh",
                        "-c",
                        "test \"$(cat \"$CARGO_TARGET_DIR/debug/deps/libh.rlib\")\" = 'hydrated-v2'",
                    ],
                ),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(
            out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.compile_cache_seed_outcome.as_deref(), Some("hit_copy"));

        // Escaping symlink inside --src is refused by the script when present.
        #[cfg(unix)]
        if ran_script {
            let outside = tmp.path().join("outside.txt");
            std::fs::write(&outside, b"secret").unwrap();
            std::os::unix::fs::symlink(&outside, src_target.join("debug/escape.link")).unwrap();
            let bad = Command::new(&script)
                .args([
                    "--repo",
                    "fike/hydrate-bad",
                    "--src",
                    src_target.to_str().unwrap(),
                    "--seed-root",
                    seed_root.to_str().unwrap(),
                    "--rustc-version-text",
                    rustc_text,
                ])
                .output()
                .expect("run hydrate with escaping symlink");
            assert!(!bad.status.success());
            set_tree_writable(&seed_root, true);
        }
    }

    #[tokio::test]
    async fn issue_246_depth_limits_owner_writable_depth1_scan_and_overlay_runner() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Depth-1 subdirectory file catches inverted recursion guard in scan_seed_tree_confined.
        let depth1_seed = tmp.path().join("depth1");
        std::fs::create_dir_all(depth1_seed.join("d1")).unwrap();
        std::fs::write(depth1_seed.join("d1/f.bin"), b"12345").unwrap();
        assert_eq!(
            verify_seed_tree_confined(&depth1_seed, Some(5)).unwrap(),
            SeedScanResult::Ready(5)
        );
        assert_eq!(
            verify_seed_tree_confined(&depth1_seed, Some(4)).unwrap(),
            SeedScanResult::TooLarge
        );

        // 2. Exact MAX_SEED_SYMLINK_DEPTH (64) succeeds; 65 fails with InvalidData for scan & copy.
        let deep_ok = tmp.path().join("deep-ok");
        let mut cur = deep_ok.clone();
        for i in 0..MAX_SEED_SYMLINK_DEPTH {
            cur = cur.join(format!("l{i}"));
        }
        std::fs::create_dir_all(&cur).unwrap();
        std::fs::write(cur.join("leaf.bin"), b"ok").unwrap();
        assert_eq!(
            verify_seed_tree_confined(&deep_ok, None).unwrap(),
            SeedScanResult::Ready(2)
        );
        let deep_ok_dst = tmp.path().join("deep-ok-dst");
        copy_seed_tree(&deep_ok, &deep_ok, &deep_ok_dst, 0, None).unwrap();

        let deep_bad = cur.join("l64");
        std::fs::create_dir_all(&deep_bad).unwrap();
        assert_eq!(
            verify_seed_tree_confined(&deep_ok, None)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        let deep_bad_dst = tmp.path().join("deep-bad-dst");
        assert_eq!(
            copy_seed_tree(&deep_ok, &deep_ok, &deep_bad_dst, 0, None)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        // 3. owner_writable_mode & ensure_owner_writable bitmask checks.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(owner_writable_mode(0o755, true), None);
            assert_eq!(owner_writable_mode(0o555, true), Some(0o755));
            assert_eq!(owner_writable_mode(0o644, false), None);
            assert_eq!(owner_writable_mode(0o444, false), Some(0o644));

            let ro_dir = tmp.path().join("ro-dir");
            let ro_file = ro_dir.join("ro.bin");
            std::fs::create_dir_all(&ro_dir).unwrap();
            std::fs::write(&ro_file, b"ro").unwrap();
            std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

            ensure_owner_writable(&ro_dir, true).unwrap();
            ensure_owner_writable(&ro_file, false).unwrap();
            assert_eq!(
                std::fs::metadata(&ro_dir).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert_eq!(
                std::fs::metadata(&ro_file).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }

        // 4. EnvOverlayRunner::with_cargo_target_seed wires seed staging through OverlayIsolatedRunner.
        let src = tmp.path().join("ov-src");
        let seeds = tmp.path().join("ov-seeds");
        let ov_target = tmp.path().join("ov-target");
        std::fs::create_dir_all(src.join("debug/deps")).unwrap();
        std::fs::write(src.join("debug/deps/libov.rlib"), b"overlay-seed").unwrap();
        let fp = compute_rustc_toolchain_fingerprint("rustc 1.98.0-ov");
        publish_cargo_target_seed(&src, &seeds, "fike/ov-seed", &fp).unwrap();
        let mut extra = BTreeMap::new();
        extra.insert(
            "CARGO_TARGET_DIR".into(),
            ov_target.to_string_lossy().into_owned(),
        );
        let ov_runner = crate::OverlayIsolatedRunner::with_extra_env(extra).with_cargo_target_seed(
            CargoTargetSeedConfig {
                seed_root: seeds,
                mode: CargoTargetSeedMode::CopyOnly,
                max_copy_bytes: 1024 * 1024,
                toolchain_fingerprint: fp,
            },
        );
        let ws = tempfile::tempdir().unwrap();
        let ctx = StepDispatchContext {
            repo_id: "fike/ov-seed".into(),
            ..Default::default()
        };
        let out = ov_runner
            .execute_step_with_context(ws.path(), &mk_step("ov", vec!["true"]), &ctx)
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.compile_cache_seed_outcome.as_deref(), Some("hit_copy"));
    }

    #[cfg(unix)]
    #[test]
    fn ops_c2_rejects_absolute_symlinks_versions_generations_and_evicts_overlays() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("abs-src");
        let seed_root = tmp.path().join("seeds");
        std::fs::create_dir_all(src.join("debug/deps")).unwrap();
        let target_file = src.join("debug/deps/real.rlib");
        std::fs::write(&target_file, b"v1").unwrap();

        let fp = compute_rustc_toolchain_fingerprint("rustc 1.98.0-ops-c2");
        let repo_id = "fike/ops-c2";
        let repo_scope = derive_repo_scope_for_id(repo_id);

        // 1. Absolute symlink inside source (even targeting inside src) must be rejected by publish & scan.
        let abs_link = src.join("debug/deps/abs.rlib");
        std::os::unix::fs::symlink(&target_file, &abs_link).unwrap();
        let pub_err = publish_cargo_target_seed(&src, &seed_root, repo_id, &fp).unwrap_err();
        assert_eq!(pub_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(pub_err.to_string().contains("absolute seed symlink"));
        std::fs::remove_file(&abs_link).unwrap();

        // 2. Legacy real directory migrates into .generations/ and stays intact until retention cap.
        let repo_dir = seed_root.join(&repo_scope);
        let legacy_dir = repo_dir.join(&fp);
        std::fs::create_dir_all(legacy_dir.join("debug/deps")).unwrap();
        std::fs::write(legacy_dir.join("debug/deps/real.rlib"), b"legacy-v0").unwrap();
        std::fs::write(legacy_dir.join("debug/deps/legacy_only.rlib"), b"keep-me").unwrap();

        let pub1 = publish_cargo_target_seed(&src, &seed_root, repo_id, &fp).unwrap();
        assert!(
            std::fs::symlink_metadata(&pub1)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let link1 = std::fs::read_link(&pub1).unwrap();
        assert!(!link1.is_absolute(), "seed symlink must be relative");
        assert!(link1.starts_with(SEED_GENERATIONS_DIR));
        assert_eq!(
            std::fs::read(pub1.join("debug/deps/real.rlib")).unwrap(),
            b"v1"
        );
        let gens_dir = repo_dir.join(SEED_GENERATIONS_DIR);
        let list_gens = || {
            let mut v: Vec<String> = std::fs::read_dir(&gens_dir)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };
        let gens_after_v1 = list_gens();
        assert_eq!(gens_after_v1.len(), 2, "legacy + gen1 retained");
        let legacy_gen = gens_dir.join(gens_after_v1.first().unwrap());
        assert!(legacy_gen.join("debug/deps/legacy_only.rlib").exists());
        // Mark legacy generation read-only so pruning must restore owner write bits.
        std::fs::set_permissions(
            legacy_gen.join("debug/deps/legacy_only.rlib"),
            std::fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        std::fs::set_permissions(
            legacy_gen.join("debug/deps"),
            std::fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        std::fs::set_permissions(&legacy_gen, std::fs::Permissions::from_mode(0o555)).unwrap();

        // Publish v2 (total 3: legacy, gen1, gen2) -> legacy still kept.
        std::fs::write(&target_file, b"v2").unwrap();
        publish_cargo_target_seed(&src, &seed_root, repo_id, &fp).unwrap();
        let gens_after_v2 = list_gens();
        assert_eq!(gens_after_v2.len(), 3);
        let gen1_dir = gens_dir.join(gens_after_v2.get(1).unwrap());
        assert!(legacy_gen.exists());
        assert_eq!(
            std::fs::read(gen1_dir.join("debug/deps/real.rlib")).unwrap(),
            b"v1"
        );

        // Publish v3 (total 4 -> prunes oldest read-only legacy generation, retains gen1..gen3).
        std::fs::write(&target_file, b"v3").unwrap();
        let pub3 = publish_cargo_target_seed(&src, &seed_root, repo_id, &fp).unwrap();
        let gens_after_v3 = list_gens();
        assert_eq!(gens_after_v3.len(), RETAINED_SEED_GENERATIONS);
        assert!(!legacy_gen.exists(), "oldest legacy gen must be pruned");
        assert!(
            gen1_dir.exists(),
            "gen1 must remain retained for live mounts"
        );
        assert_eq!(
            std::fs::read(pub3.join("debug/deps/real.rlib")).unwrap(),
            b"v3"
        );

        // 3. Absolute symlink injected directly into an existing seed dir is rejected in CopyOnly & OverlayOnly.
        let injected_abs = pub3.join("debug/deps/injected_abs.rlib");
        std::os::unix::fs::symlink(pub3.join("debug/deps/real.rlib"), &injected_abs).unwrap();
        let overlays = Mutex::new(HashMap::new());
        for mode in [
            CargoTargetSeedMode::CopyOnly,
            CargoTargetSeedMode::OverlayOnly,
        ] {
            let cfg = CargoTargetSeedConfig {
                seed_root: seed_root.clone(),
                mode,
                max_copy_bytes: 1024 * 1024,
                toolchain_fingerprint: fp.clone(),
            };
            let (_, rep) = stage_seed_into_slot(
                &tmp.path().join(format!("slot-{mode:?}")),
                &cfg,
                &repo_scope,
                &overlays,
            );
            assert_eq!(rep.outcome, CargoTargetSeedOutcome::Error);
        }
        std::fs::remove_file(&injected_abs).unwrap();

        // 4. hydrate-cargo-target-seed.sh mirrors generations + absolute symlink rejection when present.
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/scripts/hydrate-cargo-target-seed.sh");
        if script.exists() {
            let sh_repo = "fike/ops-c2-script";
            let sh_scope = derive_repo_scope_for_id(sh_repo);
            let rustc_text = "rustc 1.98.0-ops-c2-script\nhost: x86_64-unknown-linux-gnu\n";
            let sh_fp = compute_rustc_toolchain_fingerprint(rustc_text);
            let sh_target = seed_root.join(&sh_scope).join(&sh_fp);
            let sh_gens = seed_root.join(&sh_scope).join(SEED_GENERATIONS_DIR);

            // Seed 4 consecutive versions via script and verify relative symlink + retention == 3.
            for ver in ["sv1", "sv2", "sv3", "sv4"] {
                std::fs::write(&target_file, ver.as_bytes()).unwrap();
                let out = Command::new(&script)
                    .args([
                        "--repo",
                        sh_repo,
                        "--src",
                        src.to_str().unwrap(),
                        "--seed-root",
                        seed_root.to_str().unwrap(),
                        "--rustc-version-text",
                        rustc_text,
                    ])
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "stderr: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            assert!(
                std::fs::symlink_metadata(&sh_target)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert!(!std::fs::read_link(&sh_target).unwrap().is_absolute());
            assert_eq!(
                std::fs::read(sh_target.join("debug/deps/real.rlib")).unwrap(),
                b"sv4"
            );
            let sh_gen_count = std::fs::read_dir(&sh_gens)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .count();
            assert_eq!(sh_gen_count, RETAINED_SEED_GENERATIONS);

            // Absolute symlink inside --src must be rejected by hydrate script.
            std::os::unix::fs::symlink(&target_file, src.join("debug/deps/abs_sh.rlib")).unwrap();
            let bad = Command::new(&script)
                .args([
                    "--repo",
                    "fike/ops-c2-script-bad",
                    "--src",
                    src.to_str().unwrap(),
                    "--seed-root",
                    seed_root.to_str().unwrap(),
                    "--rustc-version-text",
                    rustc_text,
                ])
                .output()
                .unwrap();
            assert!(!bad.status.success());
            assert!(String::from_utf8_lossy(&bad.stderr).contains("absolute symlink"));
            std::fs::remove_file(src.join("debug/deps/abs_sh.rlib")).unwrap();
            set_tree_writable(&seed_root, true);
        }

        // 5. Overlay eviction helpers handle absent, direct, canonicalized-symlink, and failed-unmount cases.
        let slot_a = tmp.path().join("slot-a");
        std::fs::create_dir_all(&slot_a).unwrap();
        let slot_a_alias = tmp.path().join("slot-a-alias");
        std::os::unix::fs::symlink(&slot_a, &slot_a_alias).unwrap();

        let canon_slot_a = std::fs::canonicalize(&slot_a).unwrap();
        assert_eq!(normalize_slot_key(&slot_a_alias), canon_slot_a);

        let map: Mutex<HashMap<PathBuf, OverlayMount>> = Mutex::new(HashMap::new());
        assert!(evict_seed_overlay_for_slot(&map, &slot_a));

        let m_ok = OverlayMount::copy_fallback(&src).unwrap();
        map.lock().unwrap().insert(canon_slot_a, m_ok);
        let mut called = 0usize;
        assert!(evict_seed_overlay_with(&map, &slot_a_alias, |m| {
            called += 1;
            m.unmount()
        }));
        assert_eq!(called, 1);
        assert!(map.lock().unwrap().is_empty());

        let m_fail = OverlayMount::copy_fallback(&src).unwrap();
        map.lock().unwrap().insert(slot_a.clone(), m_fail);
        assert!(!evict_seed_overlay_with(&map, &slot_a, |_| false));
        assert!(
            !map.lock().unwrap().is_empty(),
            "failed unmount must retain overlay entry so it is not leaked"
        );
        assert!(evict_seed_overlay_with(&map, &slot_a, |m| m.unmount()));
        assert!(map.lock().unwrap().is_empty());

        // Runner trait default & Env*Runner overrides return true when no overlay is mounted.
        assert!(LocalIsolatedRunner.release_cargo_target_slot(&slot_a));
        let env_local = LocalIsolatedRunner::with_extra_env(BTreeMap::new());
        let env_ovl = crate::OverlayIsolatedRunner::with_extra_env(BTreeMap::new());
        assert!(env_local.release_cargo_target_slot(&slot_a));
        assert!(env_ovl.release_cargo_target_slot(&slot_a));

        assert!(is_cargo_seed_overlay_merged_dir(
            Path::new("/tmp/slot-0/.overlay/tmp1/merged"),
            true
        ));
        assert!(!is_cargo_seed_overlay_merged_dir(
            Path::new("/tmp/slot-0/.overlay/tmp1/merged"),
            false
        ));
        assert!(!is_cargo_seed_overlay_merged_dir(
            Path::new("/tmp/slot-0/.overlay/tmp1/upper"),
            true
        ));
        assert!(!is_cargo_seed_overlay_merged_dir(
            Path::new("/tmp/slot-0/other/tmp1/merged"),
            true
        ));
        assert!(!is_cargo_seed_overlay_merged_dir(Path::new("merged"), true));
    }

    #[tokio::test]
    async fn issue_273_auto_seed_hydration_guards_multi_profile_and_rate_limit() {
        let _seed_publish_guard = SEED_PUBLISH_TEST_LOCK.lock().await;
        let tmp = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let seed_root = tmp.path().join("seeds");
        let base_target = tmp.path().join("target-base");
        let fp =
            compute_rustc_toolchain_fingerprint("rustc 1.98.0\nhost: x86_64-unknown-linux-gnu");

        assert_eq!(SeedHydrationOutcome::Published.as_str(), "published");
        assert_eq!(SeedHydrationOutcome::Skipped.as_str(), "skipped");
        assert_eq!(SeedHydrationOutcome::Error.as_str(), "error");
        assert!(should_skip_seed_entry(std::ffi::OsStr::new(".overlay")));

        let ok_step = mk_step("build", vec!["true"]);
        let ok_ctx = StepDispatchContext {
            repo_id: "fike/sumex".into(),
            risk_level: "LOW".into(),
            hydrate_cargo_target_seed: true,
            allow_compiler_cache_write: true,
            ..Default::default()
        };
        assert!(should_hydrate_cargo_target_seed(&ok_step, &ok_ctx, 0));
        // Verify every single one of the 8 fail-closed guards independently.
        assert!(!should_hydrate_cargo_target_seed(&ok_step, &ok_ctx, 1));
        assert!(!should_hydrate_cargo_target_seed(
            &ok_step,
            &StepDispatchContext {
                hydrate_cargo_target_seed: false,
                ..ok_ctx.clone()
            },
            0
        ));
        assert!(!should_hydrate_cargo_target_seed(
            &ok_step,
            &StepDispatchContext {
                allow_compiler_cache_write: false,
                ..ok_ctx.clone()
            },
            0
        ));
        assert!(!should_hydrate_cargo_target_seed(
            &ok_step,
            &StepDispatchContext {
                require_ephemeral_vm: true,
                ..ok_ctx.clone()
            },
            0
        ));
        assert!(!should_hydrate_cargo_target_seed(
            &ok_step,
            &StepDispatchContext {
                repo_id: "   ".into(),
                ..ok_ctx.clone()
            },
            0
        ));
        assert!(!should_hydrate_cargo_target_seed(
            &ok_step,
            &StepDispatchContext {
                risk_level: "high".into(),
                ..ok_ctx.clone()
            },
            0
        ));
        let mut eph_step = ok_step.clone();
        eph_step.isolation = IsolationTier::EphemeralVm;
        assert!(!should_hydrate_cargo_target_seed(&eph_step, &ok_ctx, 0));
        let mut rel_step = ok_step;
        rel_step.stage = Stage::Release;
        assert!(!should_hydrate_cargo_target_seed(&rel_step, &ok_ctx, 0));

        // Artifact detection checks debug, release, and llvm-cov-target.
        let art_dir = tmp.path().join("art-check");
        assert!(!has_cargo_target_artifacts(&art_dir));
        std::fs::create_dir_all(art_dir.join("debug")).unwrap();
        assert!(!has_cargo_target_artifacts(&art_dir));
        std::fs::write(art_dir.join("debug/bin"), b"b").unwrap();
        assert!(has_cargo_target_artifacts(&art_dir));

        let cov_dir = tmp.path().join("cov-check");
        std::fs::create_dir_all(cov_dir.join("llvm-cov-target")).unwrap();
        std::fs::write(cov_dir.join("llvm-cov-target/libcov.rlib"), b"c").unwrap();
        assert!(has_cargo_target_artifacts(&cov_dir));

        let rel_dir = tmp.path().join("rel-check");
        std::fs::create_dir_all(rel_dir.join("release")).unwrap();
        std::fs::write(rel_dir.join("release/app"), b"r").unwrap();
        assert!(has_cargo_target_artifacts(&rel_dir));

        // End-to-end auto hydration via EnvLocalRunner preserves multi-profile artifacts,
        // skips `.overlay`, rate-limits repeats, and stages cleanly for Pool B consumers.
        let mut extra = BTreeMap::new();
        extra.insert(
            "CARGO_TARGET_DIR".into(),
            base_target.to_string_lossy().into_owned(),
        );
        let pub_cfg = CargoTargetSeedPublishConfig {
            seed_root: seed_root.clone(),
            toolchain_fingerprint: fp.clone(),
            min_interval: std::time::Duration::from_secs(60),
        };
        let producer =
            LocalIsolatedRunner::with_extra_env(extra).with_cargo_target_seed_publish(pub_cfg);

        // No artifacts -> skipped.
        let out_skip = producer
            .execute_step_with_context(ws.path(), &mk_step("noop", vec!["true"]), &ok_ctx)
            .await
            .unwrap();
        assert_eq!(out_skip.seed_hydration_outcome.as_deref(), Some("skipped"));

        // Populate debug + llvm-cov-target + release + .overlay (skipped).
        let build_step = mk_step(
            "build-multi",
            vec![
                "sh",
                "-c",
                "mkdir -p \"$CARGO_TARGET_DIR/debug\" \"$CARGO_TARGET_DIR/llvm-cov-target\" \"$CARGO_TARGET_DIR/release\" \"$CARGO_TARGET_DIR/.overlay\" && printf d > \"$CARGO_TARGET_DIR/debug/d.rlib\" && printf c > \"$CARGO_TARGET_DIR/llvm-cov-target/c.rlib\" && printf r > \"$CARGO_TARGET_DIR/release/r.bin\" && printf o > \"$CARGO_TARGET_DIR/.overlay/skip\"",
            ],
        );
        let out_pub = producer
            .execute_step_with_context(ws.path(), &build_step, &ok_ctx)
            .await
            .unwrap();
        assert_eq!(out_pub.exit_code, 0);
        assert_eq!(out_pub.seed_hydration_outcome.as_deref(), Some("published"));

        // Second immediate run hits rate limit -> skipped.
        let out_rl = producer
            .execute_step_with_context(ws.path(), &build_step, &ok_ctx)
            .await
            .unwrap();
        assert_eq!(out_rl.seed_hydration_outcome.as_deref(), Some("skipped"));

        // Consumer (Pool B) stages the published seed and sees all 3 profiles without .overlay.
        let consumer_target = tmp.path().join("consumer-target");
        let mut consumer_extra = BTreeMap::new();
        consumer_extra.insert(
            "CARGO_TARGET_DIR".into(),
            consumer_target.to_string_lossy().into_owned(),
        );
        let consumer = LocalIsolatedRunner::with_extra_env(consumer_extra).with_cargo_target_seed(
            CargoTargetSeedConfig {
                seed_root,
                mode: CargoTargetSeedMode::CopyOnly,
                max_copy_bytes: 1024 * 1024,
                toolchain_fingerprint: fp,
            },
        );
        let verify_step = mk_step(
            "verify-seed",
            vec![
                "sh",
                "-c",
                "test \"$(cat \"$CARGO_TARGET_DIR/debug/d.rlib\")\" = d && test \"$(cat \"$CARGO_TARGET_DIR/llvm-cov-target/c.rlib\")\" = c && test \"$(cat \"$CARGO_TARGET_DIR/release/r.bin\")\" = r && test ! -e \"$CARGO_TARGET_DIR/.overlay\"",
            ],
        );
        let out_cons = consumer
            .execute_step_with_context(ws.path(), &verify_step, &ok_ctx)
            .await
            .unwrap();
        assert_eq!(out_cons.exit_code, 0);
        assert_eq!(
            out_cons.compile_cache_seed_outcome.as_deref(),
            Some("hit_copy")
        );
        assert_eq!(out_cons.seed_hydration_outcome, None);

        // Exact rate-limit boundary: elapsed == min_interval is NOT rate-limited.
        assert!(is_seed_publish_rate_limited(
            std::time::Duration::from_secs(59),
            std::time::Duration::from_secs(60)
        ));
        assert!(!is_seed_publish_rate_limited(
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(60)
        ));
        assert!(!is_seed_publish_rate_limited(
            std::time::Duration::from_secs(61),
            std::time::Duration::from_secs(60)
        ));
    }

    #[test]
    fn pr_r1_should_skip_seed_entry_and_publish_with_options_guards() {
        assert_eq!(MIN_SEED_PUBLISH_FREE_BYTES, 536_870_912);
        assert!(is_marker_age_fresh(
            std::time::Duration::from_secs(9),
            std::time::Duration::from_secs(10)
        ));
        assert!(!is_marker_age_fresh(
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(10)
        ));
        assert!(!is_marker_age_fresh(
            std::time::Duration::ZERO,
            std::time::Duration::ZERO
        ));
        for skip in ["mutants.out", "mutants.out.old", "doc", "tmp"] {
            assert!(
                should_skip_seed_entry(std::ffi::OsStr::new(skip)),
                "expected skip for {skip}"
            );
        }
        for keep in ["debug", "deps", "release", "llvm-cov-target"] {
            assert!(
                !should_skip_seed_entry(std::ffi::OsStr::new(keep)),
                "expected keep for {keep}"
            );
        }

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src-target");
        let seed_root = tmp.path().join("seed-root");
        std::fs::create_dir_all(src.join("debug")).unwrap();
        std::fs::create_dir_all(src.join("mutants.out")).unwrap();
        std::fs::create_dir_all(src.join("doc")).unwrap();
        std::fs::create_dir_all(src.join("tmp")).unwrap();
        std::fs::write(src.join("debug/ok.rlib"), b"ok").unwrap();
        std::fs::write(src.join("mutants.out/skip.txt"), b"skip").unwrap();
        std::fs::write(src.join("doc/skip.html"), b"skip").unwrap();
        std::fs::write(src.join("tmp/skip.tmp"), b"skip").unwrap();
        let fp = "rustc-0123456789abcdef";

        // Input validation guards.
        assert!(
            publish_cargo_target_seed_with_options(
                &src,
                &seed_root,
                "   ",
                fp,
                std::time::Duration::ZERO,
                0
            )
            .is_err()
        );
        assert!(
            publish_cargo_target_seed_with_options(
                &src,
                &seed_root,
                "acme/app",
                "../bad",
                std::time::Duration::ZERO,
                0
            )
            .is_err()
        );
        let file_src = tmp.path().join("not-a-dir");
        std::fs::write(&file_src, b"x").unwrap();
        assert!(
            publish_cargo_target_seed_with_options(
                &file_src,
                &seed_root,
                "acme/app",
                fp,
                std::time::Duration::ZERO,
                0
            )
            .is_err()
        );

        // Low disk space guard skips publish cleanly (Ok(None)).
        assert_eq!(
            publish_cargo_target_seed_with_options(
                &src,
                &seed_root,
                "acme/app",
                fp,
                std::time::Duration::ZERO,
                u64::MAX
            )
            .unwrap(),
            None
        );

        let repo_scope = derive_repo_scope_for_id("acme/app");
        let repo_dir = seed_root.join(&repo_scope);
        std::fs::create_dir_all(&repo_dir).unwrap();

        // Cross-process .publish.lock contention skips publish cleanly (Ok(None)).
        #[cfg(unix)]
        {
            let lock_file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(repo_dir.join(".publish.lock"))
                .unwrap();
            lock_file.try_lock().unwrap();
            assert_eq!(
                publish_cargo_target_seed_with_options(
                    &src,
                    &seed_root,
                    "acme/app",
                    fp,
                    std::time::Duration::ZERO,
                    0
                )
                .unwrap(),
                None
            );
            lock_file.unlock().unwrap();

            // Fresh marker within min_interval skips publish cleanly.
            let marker = repo_dir.join(format!(".last-publish-{fp}"));
            std::fs::write(&marker, b"published\n").unwrap();
            assert_eq!(
                publish_cargo_target_seed_with_options(
                    &src,
                    &seed_root,
                    "acme/app",
                    fp,
                    std::time::Duration::from_secs(3600),
                    0
                )
                .unwrap(),
                None
            );

            // Eligible publish reaps stale .staging-* dir, skips excluded entries, and updates link.
            let gens_dir = repo_dir.join(SEED_GENERATIONS_DIR);
            let stale_dir = gens_dir.join(".staging-stale");
            std::fs::create_dir_all(&stale_dir).unwrap();
            std::fs::write(stale_dir.join("old.bin"), b"old").unwrap();
            reap_stale_staging_dirs(&gens_dir, std::time::Duration::ZERO);
            assert!(
                !stale_dir.exists(),
                "stale .staging-* dir must be reaped when age >= max_age"
            );

            let published = publish_cargo_target_seed_with_options(
                &src,
                &seed_root,
                "acme/app",
                fp,
                std::time::Duration::ZERO,
                0,
            )
            .unwrap()
            .expect("eligible publish must return generation link");
            assert!(published.join("debug/ok.rlib").exists());
            assert!(!published.join("mutants.out").exists());
            assert!(!published.join("doc").exists());
            assert!(!published.join("tmp").exists());
        }
    }

    #[tokio::test]
    async fn pr_r1_maybe_publish_clears_claim_on_sem_busy_and_error() {
        let _seed_publish_guard = SEED_PUBLISH_TEST_LOCK.lock().await;
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src-target");
        std::fs::create_dir_all(src.join("debug")).unwrap();
        std::fs::write(src.join("debug/a.rlib"), b"a").unwrap();
        let seed_root = tmp.path().join("seed-root");
        let mut step = mk_step("publish", vec!["true"]);
        step.stage = Stage::PostMerge;
        let ctx = StepDispatchContext {
            repo_id: "acme/app".into(),
            risk_level: "LOW".into(),
            allow_compiler_cache_write: true,
            hydrate_cargo_target_seed: true,
            ..Default::default()
        };
        let last_publish = Mutex::new(HashMap::new());
        let cfg = CargoTargetSeedPublishConfig {
            seed_root: seed_root.clone(),
            toolchain_fingerprint: "rustc-0123456789abcdef".into(),
            min_interval: std::time::Duration::from_secs(60),
        };

        // (a) Semaphore busy -> Skipped and claimed_at entry cleared.
        let sem_hold = std::sync::Arc::clone(&SEED_PUBLISH_SEM)
            .acquire_owned()
            .await
            .unwrap();
        let busy_rep = maybe_publish_cargo_target_seed(&cfg, &src, &step, &ctx, 0, &last_publish)
            .await
            .unwrap();
        assert_eq!(busy_rep.outcome, SeedHydrationOutcome::Skipped);
        assert!(last_publish.lock().unwrap().is_empty());
        drop(sem_hold);

        // (b) Publish error (invalid fingerprint) -> Error and claimed_at entry cleared.
        let bad_cfg = CargoTargetSeedPublishConfig {
            seed_root,
            toolchain_fingerprint: "../bad".into(),
            min_interval: std::time::Duration::from_secs(60),
        };
        let err_rep =
            maybe_publish_cargo_target_seed(&bad_cfg, &src, &step, &ctx, 0, &last_publish)
                .await
                .unwrap();
        assert_eq!(err_rep.outcome, SeedHydrationOutcome::Error);
        assert!(last_publish.lock().unwrap().is_empty());
    }

    #[test]
    fn pr_r1_copy_or_reflink_file_skips_copy_when_reflinked_and_falls_back_otherwise() {
        let tmp = tempfile::tempdir().unwrap();
        let src_path = tmp.path().join("src.bin");
        std::fs::write(&src_path, b"seed-payload-bytes").unwrap();
        let cap_dir =
            cap_std::fs::Dir::open_ambient_dir(tmp.path(), cap_std::ambient_authority()).unwrap();
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.write(true).create_new(true);

        let mut src_fallback = std::fs::File::open(&src_path).unwrap();
        let mut dst_fallback = cap_dir.open_with("copied.bin", &opts).unwrap();
        let did_reflink_fallback =
            copy_or_reflink_file(&mut src_fallback, &mut dst_fallback, |_, _| false).unwrap();
        assert!(!did_reflink_fallback);
        assert_eq!(
            std::fs::read(tmp.path().join("copied.bin")).unwrap(),
            b"seed-payload-bytes"
        );

        let mut src_reflink = std::fs::File::open(&src_path).unwrap();
        let mut dst_reflink = cap_dir.open_with("reflinked.bin", &opts).unwrap();
        let did_reflink_ok =
            copy_or_reflink_file(&mut src_reflink, &mut dst_reflink, |_, _| true).unwrap();
        assert!(did_reflink_ok);
        assert!(
            std::fs::read(tmp.path().join("reflinked.bin"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn issue_302_has_cargo_target_artifacts_rejects_metadata_only_and_accepts_codegen() {
        assert_eq!(SEED_PUBLISH_TIMEOUT, std::time::Duration::from_secs(180));
        let tmp = tempfile::tempdir().unwrap();

        // Hidden/.rmeta/.d only trees must NOT trigger seed publishing.
        let meta_dir = tmp.path().join("meta-only");
        std::fs::create_dir_all(meta_dir.join("debug/deps")).unwrap();
        std::fs::write(meta_dir.join("debug/.cargo-lock"), b"").unwrap();
        assert!(!has_cargo_target_artifacts(&meta_dir));
        std::fs::write(meta_dir.join("debug/foo.rmeta"), b"m").unwrap();
        assert!(!has_cargo_target_artifacts(&meta_dir));
        std::fs::write(meta_dir.join("debug/foo.d"), b"d").unwrap();
        assert!(!has_cargo_target_artifacts(&meta_dir));
        std::fs::write(meta_dir.join("debug/deps/liba.rmeta"), b"m").unwrap();
        std::fs::write(meta_dir.join("debug/deps/liba.d"), b"d").unwrap();
        std::fs::write(meta_dir.join("debug/deps/.hidden.rlib"), b"h").unwrap();
        assert!(!has_cargo_target_artifacts(&meta_dir));

        // Compiled dep extensions must all be recognized.
        for ext in ["rlib", "a", "so", "dylib", "dll", "exe"] {
            let ext_dir = tmp.path().join(format!("ext-{ext}"));
            std::fs::create_dir_all(ext_dir.join("debug/deps")).unwrap();
            std::fs::write(ext_dir.join(format!("debug/deps/liba.{ext}")), b"x").unwrap();
            assert!(
                has_cargo_target_artifacts(&ext_dir),
                "expected codegen detection for .{ext}"
            );
        }

        // llvm-cov-target/debug/deps/*.rlib must be recognized, while debug/debug/deps/*.rlib must not.
        let cov_nested = tmp.path().join("cov-nested");
        std::fs::create_dir_all(cov_nested.join("llvm-cov-target/debug/deps")).unwrap();
        std::fs::write(
            cov_nested.join("llvm-cov-target/debug/deps/libcov.rlib"),
            b"c",
        )
        .unwrap();
        assert!(has_cargo_target_artifacts(&cov_nested));

        let dbg_nested = tmp.path().join("dbg-nested");
        std::fs::create_dir_all(dbg_nested.join("debug/debug/deps")).unwrap();
        std::fs::write(dbg_nested.join("debug/debug/deps/libwrong.rlib"), b"w").unwrap();
        assert!(!has_cargo_target_artifacts(&dbg_nested));
    }

    #[tokio::test]
    async fn issue_302_cancel_aborts_seed_copy_and_publish_cleanly() {
        let _seed_publish_guard = SEED_PUBLISH_TEST_LOCK.lock().await;
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        std::fs::create_dir_all(src.join("debug/deps")).unwrap();
        std::fs::write(src.join("debug/deps/libx.rlib"), b"x").unwrap();
        let seed_root = tmp.path().join("seed-root");

        let cancelled = AtomicBool::new(true);
        let err = copy_seed_tree(&src, &src, &dst, 0, Some(&cancelled)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
        assert!(!dst.join("debug/deps/libx.rlib").exists());

        let pub_err = publish_cargo_target_seed_with_options_and_cancel(
            &src,
            &seed_root,
            "acme/cancel",
            "rustc-0123456789abcdef",
            std::time::Duration::ZERO,
            0,
            Some(&cancelled),
        )
        .unwrap_err();
        assert_eq!(pub_err.kind(), std::io::ErrorKind::Interrupted);
        let scope = derive_repo_scope_for_id("acme/cancel");
        assert!(
            !seed_root
                .join(&scope)
                .join("rustc-0123456789abcdef")
                .exists()
        );
    }
}
