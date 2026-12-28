// SPDX-License-Identifier: Apache-2.0

use super::PatchError;
use super::index::{read_full_unix_mode, walkdir_io_err_with_rel_path};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Default maximum size for a single declared output file read from a workspace (64 MiB).
pub const DEFAULT_MAX_OUTPUT_FILE_BYTES: u64 = 67_108_864;

/// Default maximum cumulative size for all declared output files collected from a step (256 MiB).
pub const DEFAULT_MAX_TOTAL_OUTPUT_BYTES: u64 = 268_435_456;
/// Regular file collected from a workspace matching declared `step.outputs` globs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedOutput {
    pub rel_path: String,
    pub bytes: Vec<u8>,
    pub mode: u32,
}
pub(super) fn build_globset(input_globs: &[String]) -> Result<globset::GlobSet, PatchError> {
    let mut builder = globset::GlobSetBuilder::new();
    for g in input_globs {
        builder.add(globset::Glob::new(g)?);
    }
    Ok(builder.build()?)
}

/// Compiled relative glob matcher for declared `step.outputs` patterns.
#[derive(Debug, Clone)]
pub struct OutputMatcher(globset::GlobSet);

impl OutputMatcher {
    /// Compiles and validates relative `step.outputs` globs (rejecting traversal or absolute paths).
    pub fn new(outputs: &[String]) -> Result<Self, PatchError> {
        build_output_globset(outputs).map(Self)
    }

    /// Returns `true` if `rel` matches any declared output pattern.
    pub fn is_match(&self, rel: &Path) -> bool {
        self.0.is_match(rel)
    }
}

/// Compiles and validates relative `step.outputs` glob patterns (rejecting traversal or absolute paths).
pub fn build_output_globset(outputs: &[String]) -> Result<globset::GlobSet, PatchError> {
    let mut builder = globset::GlobSetBuilder::new();
    for raw in outputs {
        let validated = match crate::boundary::ValidatedGlob::parse(raw) {
            Ok(glob) => glob,
            Err(crate::boundary::BoundaryError::InvalidGlob { .. }) => {
                builder.add(globset::Glob::new(raw)?);
                continue;
            }
            Err(_) => return Err(PatchError::UnsafePath(raw.clone())),
        };
        let normalized = validated
            .as_str()
            .strip_prefix("./")
            .unwrap_or(validated.as_str());
        builder.add(globset::Glob::new(normalized)?);
    }
    Ok(builder.build()?)
}
pub(super) fn read_bounded_file_bytes(
    mut file: std::fs::File,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, PatchError> {
    if file.metadata()?.len() > max_bytes {
        return Err(PatchError::SizeLimitExceeded(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(PatchError::SizeLimitExceeded(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(bytes)
}

/// Collects regular files matching declared `step.outputs` globs (including under `target/` and
/// `node_modules/` when explicitly matched) without following symlinks, enforcing default byte caps.
pub fn collect_declared_output_files(
    ws_root: &Path,
    outputs: &[String],
) -> Result<Vec<CollectedOutput>, PatchError> {
    collect_declared_output_files_with_limits(
        ws_root,
        outputs,
        DEFAULT_MAX_OUTPUT_FILE_BYTES,
        DEFAULT_MAX_TOTAL_OUTPUT_BYTES,
    )
}

/// Collects regular files matching declared `step.outputs` globs via `cap_std::fs::Dir`
/// without following symlinks, enforcing per-file and cumulative byte limits.
pub fn collect_declared_output_files_with_limits(
    ws_root: &Path,
    outputs: &[String],
    max_file_bytes: u64,
    max_total_bytes: u64,
) -> Result<Vec<CollectedOutput>, PatchError> {
    if outputs.is_empty() {
        return Ok(Vec::new());
    }
    let globset = build_output_globset(outputs)?;
    let ws_cap_dir = cap_std::fs::Dir::open_ambient_dir(ws_root, cap_std::ambient_authority())?;
    let mut collected = Vec::new();
    let mut total_bytes = 0u64;
    for entry_res in WalkDir::new(ws_root)
        .min_depth(1)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !(e.depth() == 1 && e.file_type().is_dir() && e.file_name() == ".git"))
    {
        let entry = entry_res.map_err(std::io::Error::from)?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(ws_root)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if !globset.is_match(rel) {
            continue;
        }
        let rel_str = rel
            .to_str()
            .ok_or_else(|| PatchError::UnsafePath(rel.to_string_lossy().to_string()))?;
        let clean = validate_rel_workspace_path(rel_str)?;
        ensure_no_symlink_in_path(ws_root, &clean, true)?;
        let cap_meta = ws_cap_dir.symlink_metadata(&clean)?;
        if !cap_meta.is_file() {
            return Err(PatchError::UnsafePath(clean.to_string_lossy().to_string()));
        }
        let std_file = ws_cap_dir.open(&clean)?.into_std();
        let meta = std_file.metadata()?;
        let clean_str = clean.to_string_lossy().to_string();
        let bytes = read_bounded_file_bytes(std_file, max_file_bytes, &clean_str)?;
        let next_total = total_bytes.saturating_add(bytes.len() as u64);
        if next_total > max_total_bytes {
            return Err(PatchError::SizeLimitExceeded(format!(
                "declared outputs exceed maximum total size ({max_total_bytes} bytes)"
            )));
        }
        total_bytes = next_total;
        let mode = read_full_unix_mode(&meta);
        collected.push(CollectedOutput {
            rel_path: clean_str,
            bytes,
            mode,
        });
    }
    collected.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(collected)
}

pub(super) fn write_confined_file(
    ws_dir: &cap_std::fs::Dir,
    rel: &Path,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<(), PatchError> {
    if let Some(parent) = rel.parent()
        && !parent.as_os_str().is_empty()
    {
        ws_dir.create_dir_all(parent)?;
    }
    if let Ok(meta) = ws_dir.symlink_metadata(rel)
        && meta.is_file()
    {
        ws_dir.remove_file(rel)?;
    }
    let mut opts = cap_std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let mut file = ws_dir.open_with(rel, &opts)?;
    file.write_all(bytes)?;
    #[cfg(unix)]
    if let Some(raw_mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        file.into_std()
            .set_permissions(std::fs::Permissions::from_mode(raw_mode & 0o777))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Writes a single declared output file into `ws_root`, rejecting path traversal or symlink escapes.
pub fn write_safe_output_file(
    ws_root: &Path,
    rel_path: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), PatchError> {
    let clean = validate_rel_workspace_path(rel_path)?;
    ensure_no_symlink_in_path(ws_root, &clean, true)?;
    let ws_cap_dir = cap_std::fs::Dir::open_ambient_dir(ws_root, cap_std::ambient_authority())?;
    write_confined_file(&ws_cap_dir, &clean, bytes, (mode != 0).then_some(mode))
}

/// Restores collected declared output files into `ws_root` safely.
pub fn write_declared_outputs(
    ws_root: &Path,
    outputs: &[CollectedOutput],
) -> Result<(), PatchError> {
    for output in outputs {
        write_safe_output_file(ws_root, &output.rel_path, &output.bytes, output.mode)?;
    }
    Ok(())
}

pub(super) fn validate_rel_workspace_path(raw: &str) -> Result<PathBuf, PatchError> {
    crate::boundary::WorkspaceRelPath::parse(raw)
        .map(crate::boundary::WorkspaceRelPath::into_path_buf)
        .map_err(|_| PatchError::UnsafePath(raw.to_string()))
}

pub(super) fn ensure_no_symlink_in_path(
    root: &Path,
    rel: &Path,
    check_leaf: bool,
) -> Result<(), PatchError> {
    let mut cur = root.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(comp) = comps.next() {
        let is_leaf = comps.peek().is_none();
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            if (!is_leaf || check_leaf)
                && let Ok(meta) = std::fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return Err(PatchError::UnsafePath(rel.to_string_lossy().to_string()));
            }
        }
    }
    Ok(())
}

pub(super) const MAX_SYMLINK_HOPS: usize = 40;

pub(super) enum SymlinkPathStep {
    Parent,
    Normal(OsString),
    Unsafe,
}

pub(super) fn push_symlink_target_steps(target: &Path, pending: &mut VecDeque<SymlinkPathStep>) {
    let mut steps = Vec::new();
    for comp in target.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => steps.push(SymlinkPathStep::Parent),
            std::path::Component::Normal(seg) => {
                steps.push(SymlinkPathStep::Normal(seg.to_os_string()))
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                steps.push(SymlinkPathStep::Unsafe);
            }
        }
    }
    for step in steps.into_iter().rev() {
        pending.push_front(step);
    }
}

pub(super) fn verify_symlink_contained(root: &Path, link_rel: &Path) -> Result<(), PatchError> {
    let err = || PatchError::UnsafePath(link_rel.to_string_lossy().to_string());
    let raw_target = std::fs::read_link(root.join(link_rel))?;
    let mut cur_comps: Vec<OsString> = link_rel
        .parent()
        .into_iter()
        .flat_map(|p| p.components())
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    let mut pending = VecDeque::new();
    push_symlink_target_steps(&raw_target, &mut pending);
    let mut hops_rem = MAX_SYMLINK_HOPS;
    while let Some(step) = pending.pop_front() {
        match step {
            SymlinkPathStep::Unsafe => return Err(err()),
            SymlinkPathStep::Parent => {
                if cur_comps.pop().is_none() {
                    return Err(err());
                }
            }
            SymlinkPathStep::Normal(seg) => {
                cur_comps.push(seg);
                let mut candidate = root.to_path_buf();
                for c in &cur_comps {
                    candidate.push(c);
                }
                if let Ok(meta) = std::fs::symlink_metadata(&candidate)
                    && meta.file_type().is_symlink()
                {
                    hops_rem = hops_rem.checked_sub(1).ok_or_else(err)?;
                    let nested_target = std::fs::read_link(&candidate)?;
                    cur_comps.pop();
                    push_symlink_target_steps(&nested_target, &mut pending);
                }
            }
        }
    }
    Ok(())
}

pub(super) fn validate_workspace_symlinks(root: &Path) -> Result<(), PatchError> {
    ensure_no_symlink_in_path(root, Path::new(".sumex/pipeline.ts"), true)?;
    for entry_res in WalkDir::new(root).min_depth(1).follow_links(false) {
        let entry = entry_res.map_err(|e| walkdir_io_err_with_rel_path(e, root))?;
        if !entry.file_type().is_symlink() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        verify_symlink_contained(root, rel)?;
    }
    Ok(())
}
