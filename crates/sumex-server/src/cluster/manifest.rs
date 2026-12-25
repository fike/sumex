// SPDX-License-Identifier: Apache-2.0

use super::l1_cas::{
    SYMLINK_UNIX_MODE, ensure_no_symlink_ancestors, sanitize_rel_path, sanitize_symlink_target,
    strip_sha256_prefix,
};
use super::worker_service::read_unix_mode;
use crate::engine::pb;
use globset::{Glob, GlobSet, GlobSetBuilder};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use sumex_core::{Sha256Digest, StepSpec, WorkspaceFileIndex, WorkspaceRelPath};
use sumex_runner::{RunnerError, StepDispatchContext};

pub(super) const REQUIRED_MANIFEST_GLOBS: &[&str] = &[
    "**/Cargo.toml",
    "Cargo.lock",
    ".cargo/config.toml",
    "rust-toolchain.toml",
    "rust-toolchain",
    "**/src/lib.rs",
    "**/src/main.rs",
    "**/src/bin/*.rs",
    "**/src/bin/*/main.rs",
    "**/build.rs",
    "clippy.toml",
    ".clippy.toml",
    "rustfmt.toml",
    ".rustfmt.toml",
    "deny.toml",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "tsconfig*.json",
    "pyproject.toml",
    "uv.lock",
    "poetry.lock",
    "requirements*.txt",
    "go.mod",
    "go.sum",
    "go.work",
    "pom.xml",
    "build.gradle*",
    "settings.gradle*",
    ".sumex/**",
];

pub(super) fn required_manifest_globset() -> &'static GlobSet {
    static GLOBSET: std::sync::OnceLock<GlobSet> = std::sync::OnceLock::new();
    GLOBSET.get_or_init(|| {
        let mut builder = GlobSetBuilder::new();
        for pat in REQUIRED_MANIFEST_GLOBS {
            if let Ok(glob) = Glob::new(pat) {
                builder.add(glob);
            }
        }
        builder.build().unwrap_or_else(|_| GlobSet::empty())
    })
}

pub(super) fn normalize_workdir_prefix(raw: &str) -> Result<Option<PathBuf>, ()> {
    if raw.contains('\0') {
        return Err(());
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return Err(()),
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

pub(super) struct StepManifestFilter {
    pub(super) inputs: GlobSet,
    pub(super) required: &'static GlobSet,
    pub(super) workdir_prefix: Option<PathBuf>,
}

impl StepManifestFilter {
    pub(super) fn from_step(step: &StepSpec, upstream_inputs: &[String]) -> Option<Self> {
        if step.inputs.is_empty() {
            return None;
        }
        let workdir_prefix = normalize_workdir_prefix(&step.workdir).ok()?;
        let mut builder = GlobSetBuilder::new();
        for raw in step
            .inputs
            .iter()
            .chain(step.interface_inputs.iter())
            .chain(upstream_inputs.iter())
        {
            let trimmed = raw.strip_prefix("./").unwrap_or(raw);
            if trimmed.is_empty() || trimmed.contains('\0') {
                return None;
            }
            let glob = Glob::new(trimmed).ok()?;
            builder.add(glob);
        }
        let inputs = builder.build().ok()?;
        Some(Self {
            inputs,
            required: required_manifest_globset(),
            workdir_prefix,
        })
    }

    pub(super) fn matches(&self, rel: &Path) -> bool {
        if self.inputs.is_match(rel) || self.required.is_match(rel) {
            return true;
        }
        if let Some(ref prefix) = self.workdir_prefix
            && let Ok(stripped) = rel.strip_prefix(prefix)
            && !stripped.as_os_str().is_empty()
        {
            return self.inputs.is_match(stripped) || self.required.is_match(stripped);
        }
        false
    }
}

pub(super) fn resolve_contained_symlink_target(
    link_rel: &Path,
    raw_target: &str,
) -> Result<PathBuf, RunnerError> {
    let target = sanitize_symlink_target(link_rel, raw_target)?;
    let mut stack: Vec<std::ffi::OsString> = link_rel
        .parent()
        .map(|p| {
            p.components()
                .filter_map(|c| match c {
                    Component::Normal(seg) => Some(seg.to_os_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    for comp in target.components() {
        match comp {
            Component::Normal(seg) => stack.push(seg.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(RunnerError::Remote(format!(
                        "symlink target '{raw_target}' for '{}' escapes workspace root",
                        link_rel.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(RunnerError::Remote(format!(
                    "absolute symlink target '{raw_target}' not permitted for '{}'",
                    link_rel.display()
                )));
            }
        }
    }
    Ok(stack.into_iter().collect())
}

pub(super) fn build_workspace_manifest(
    workspace_root: &Path,
    step: &StepSpec,
    ctx: &StepDispatchContext,
) -> Result<(Vec<pb::WorkspaceFileEntry>, HashMap<String, PathBuf>), RunnerError> {
    let owned_index;
    let (file_hashes, symlinks): (&BTreeMap<String, String>, &BTreeMap<String, String>) =
        if ctx.file_hashes.is_empty() && ctx.symlinks.is_empty() {
            owned_index = WorkspaceFileIndex::scan(workspace_root)?;
            (owned_index.files(), owned_index.symlinks())
        } else {
            (&ctx.file_hashes, &ctx.symlinks)
        };

    let filter = StepManifestFilter::from_step(step, &ctx.upstream_inputs);
    let (included_files, included_symlinks) = if let Some(ref filter) = filter {
        let mut norm_files = Vec::with_capacity(file_hashes.len());
        for rel_path in file_hashes.keys() {
            norm_files.push((rel_path, sanitize_rel_path(rel_path)?));
        }
        let mut norm_symlinks = Vec::with_capacity(symlinks.len());
        for (rel_path, target) in symlinks {
            norm_symlinks.push((rel_path, sanitize_rel_path(rel_path)?, target));
        }

        let mut keep_files: HashSet<PathBuf> = HashSet::new();
        let mut keep_symlinks: HashSet<PathBuf> = HashSet::new();
        let mut symlink_queue: VecDeque<(PathBuf, &str)> = VecDeque::new();

        for (_, rel) in &norm_files {
            if filter.matches(rel) {
                keep_files.insert(rel.clone());
            }
        }
        for (_, rel, target) in &norm_symlinks {
            if filter.matches(rel) && keep_symlinks.insert(rel.clone()) {
                symlink_queue.push_back((rel.clone(), target.as_str()));
            }
        }

        while let Some((link_rel, raw_target)) = symlink_queue.pop_front() {
            let resolved_target = resolve_contained_symlink_target(&link_rel, raw_target)?;
            for (_, s_rel, s_target) in &norm_symlinks {
                let is_ancestor_of_target =
                    !s_rel.as_os_str().is_empty() && resolved_target.starts_with(s_rel);
                let is_inside_target_dir = s_rel.starts_with(&resolved_target);
                if (is_ancestor_of_target || is_inside_target_dir)
                    && keep_symlinks.insert(s_rel.clone())
                {
                    symlink_queue.push_back((s_rel.clone(), s_target.as_str()));
                }
            }
            for (_, f_rel) in &norm_files {
                if f_rel.starts_with(&resolved_target) {
                    keep_files.insert(f_rel.clone());
                }
            }
        }

        (Some(keep_files), Some(keep_symlinks))
    } else {
        (None, None)
    };

    let mut entries = Vec::with_capacity(
        included_files
            .as_ref()
            .map_or(file_hashes.len(), HashSet::len)
            + included_symlinks
                .as_ref()
                .map_or(symlinks.len(), HashSet::len),
    );
    let mut by_hash = HashMap::with_capacity(
        included_files
            .as_ref()
            .map_or(file_hashes.len(), HashSet::len),
    );

    for (rel_path, digest) in file_hashes {
        if let Some(ref keep_files) = included_files {
            let clean = sanitize_rel_path(rel_path)?;
            if !keep_files.contains(&clean) {
                continue;
            }
        }
        let abs = workspace_root.join(rel_path);
        let is_regular = std::fs::symlink_metadata(&abs)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        if is_regular {
            let clean_hex = strip_sha256_prefix(digest).to_ascii_lowercase();
            let mode = read_unix_mode(&abs);
            entries.push(pb::WorkspaceFileEntry {
                path: rel_path.clone(),
                sha256: clean_hex.clone(),
                mode,
                symlink_target: String::new(),
            });
            by_hash.insert(clean_hex, abs);
        }
    }

    for (rel_path, target) in symlinks {
        let rel = sanitize_rel_path(rel_path)?;
        if let Some(ref keep_symlinks) = included_symlinks
            && !keep_symlinks.contains(&rel)
        {
            continue;
        }
        sanitize_symlink_target(&rel, target)?;
        entries.push(pb::WorkspaceFileEntry {
            path: rel_path.clone(),
            sha256: String::new(),
            mode: SYMLINK_UNIX_MODE,
            symlink_target: target.clone(),
        });
    }

    Ok((entries, by_hash))
}

pub(super) fn write_back_outputs(
    workspace_root: &Path,
    step: &StepSpec,
    exit_code: i32,
    files: &[pb::WorkspaceFileEntry],
    blobs: &[pb::BlobChunk],
) -> Result<(), RunnerError> {
    if files.is_empty() {
        return Ok(());
    }
    if exit_code != 0 || step.outputs.is_empty() {
        return Err(RunnerError::Remote(format!(
            "refusing remote output write-back for step '{}' (exit_code={exit_code}, declared_outputs={})",
            step.id,
            step.outputs.len()
        )));
    }
    let matcher = sumex_core::patch::OutputMatcher::new(&step.outputs)?;
    let ws_cap_dir =
        cap_std::fs::Dir::open_ambient_dir(workspace_root, cap_std::ambient_authority())
            .map_err(|e| RunnerError::Remote(format!("open output workspace: {e}")))?;
    let blob_map: HashMap<String, &[u8]> = blobs
        .iter()
        .filter_map(|b| {
            Sha256Digest::parse(b.sha256.as_str())
                .ok()
                .map(|d| (d.hex().to_string(), b.data.as_slice()))
        })
        .collect();
    let mut validated: Vec<(PathBuf, &[u8], u32)> = Vec::with_capacity(files.len());
    for f in files {
        if !f.symlink_target.is_empty() {
            return Err(RunnerError::Remote(format!(
                "refusing symlink output '{}' for step '{}'",
                f.path, step.id
            )));
        }
        let rel = WorkspaceRelPath::parse(&f.path)
            .map_err(|e| RunnerError::Remote(e.to_string()))?
            .into_path_buf();
        if !matcher.is_match(&rel) {
            return Err(RunnerError::Remote(format!(
                "undeclared remote output '{}' for step '{}'",
                f.path, step.id
            )));
        }
        let expected_digest =
            Sha256Digest::parse(&f.sha256).map_err(|e| RunnerError::Remote(e.to_string()))?;
        let Some(bytes) = blob_map.get(expected_digest.hex()).copied() else {
            return Err(RunnerError::Remote(format!(
                "missing output blob for '{}' ({})",
                f.path,
                expected_digest.hex()
            )));
        };
        let actual_hex = hex::encode(Sha256::digest(bytes));
        if !actual_hex.eq_ignore_ascii_case(expected_digest.hex()) {
            return Err(RunnerError::Remote(format!(
                "output sha256 mismatch for '{}': expected {}, got {actual_hex}",
                f.path,
                expected_digest.hex()
            )));
        }
        ensure_no_symlink_ancestors(workspace_root, &rel)?;
        if let Ok(meta) = ws_cap_dir.symlink_metadata(&rel)
            && meta.file_type().is_symlink()
        {
            return Err(RunnerError::Remote(format!(
                "refusing to write output over symlink '{}'",
                rel.display()
            )));
        }
        validated.push((rel, bytes, f.mode));
    }

    for (rel, bytes, mode) in validated {
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
        {
            ws_cap_dir.create_dir_all(parent)?;
        }
        let _ = ws_cap_dir.remove_file(&rel);
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut out_file = ws_cap_dir.open_with(&rel, &opts)?;
        out_file.write_all(bytes)?;
        #[cfg(unix)]
        {
            let sanitized_mode = mode & 0o777;
            if sanitized_mode != 0 {
                use std::os::unix::fs::PermissionsExt;
                out_file
                    .into_std()
                    .set_permissions(std::fs::Permissions::from_mode(sanitized_mode))?;
            }
        }
    }
    Ok(())
}

/// Encodes `ctx.step_diff` for `ExecuteRemoteStepRequest` only when the step explicitly allowlists
/// `SUMEX_DIFF_FILE`, enforcing `MAX_STEP_DIFF_BYTES`.
pub(super) fn encode_step_diff_for_rpc(
    step: &StepSpec,
    ctx: &StepDispatchContext,
) -> Result<(Vec<u8>, bool), RunnerError> {
    if !step
        .env_allowlist
        .iter()
        .any(|k| k == sumex_runner::STEP_DIFF_ENV_VAR)
    {
        return Ok((Vec::new(), false));
    }
    let Some(diff) = ctx.step_diff.as_deref() else {
        return Ok((Vec::new(), false));
    };
    if diff.len() > sumex_runner::MAX_STEP_DIFF_BYTES {
        return Err(RunnerError::Remote(format!(
            "step diff ({} bytes) exceeds {} byte limit",
            diff.len(),
            sumex_runner::MAX_STEP_DIFF_BYTES
        )));
    }
    Ok((diff.as_bytes().to_vec(), true))
}

/// Encodes `ctx.mutant_cache_seed` for `ExecuteRemoteStepRequest` only when the step explicitly
/// allowlists `SUMEX_MUTANT_CACHE_SEED`, enforcing `MAX_MUTANT_CACHE_SEED_BYTES`.
pub(super) fn encode_mutant_cache_seed_for_rpc(
    step: &StepSpec,
    ctx: &StepDispatchContext,
) -> Result<(Vec<u8>, bool), RunnerError> {
    if !step
        .env_allowlist
        .iter()
        .any(|k| k == sumex_runner::STEP_MUTANT_CACHE_SEED_ENV_VAR)
    {
        return Ok((Vec::new(), false));
    }
    let Some(seed) = ctx.mutant_cache_seed.as_deref() else {
        return Ok((Vec::new(), false));
    };
    if seed.len() > sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES {
        return Err(RunnerError::Remote(format!(
            "mutant cache seed ({} bytes) exceeds {} byte limit",
            seed.len(),
            sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES
        )));
    }
    Ok((seed.clone(), true))
}
