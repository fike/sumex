// SPDX-License-Identifier: Apache-2.0

use super::cache::{WorkspaceProvider, global_workspace_provider};
use super::diff_parse::{contains_git_binary_patch, extract_touched_paths_from_diff};
use super::git::{
    DEFAULT_GIT_LOCAL_TIMEOUT, DEFAULT_GIT_MAX_STDERR_BYTES, DEFAULT_GIT_MAX_STDOUT_BYTES,
    git_command, run_command_with_timeout, validate_base_commit,
};
use super::index::{ActionKeyInputs, WorkspaceFileIndex};
use super::outputs::{
    ensure_no_symlink_in_path, read_bounded_file_bytes, validate_rel_workspace_path,
    validate_workspace_symlinks, write_confined_file,
};
use super::{FileDelta, FileDeltaOp, PatchError};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Maximum permitted byte size for an untracked local `.sumex/pipeline.ts` carry-over (256 KiB).
pub(super) const MAX_LOCAL_PIPELINE_BYTES: u64 = 262_144;
/// Single ordered patch layer composed by [`VirtualWorkspace::materialize_stack`].
#[derive(Debug, Clone, Copy)]
pub struct StackPatch<'a> {
    pub patch_id: &'a str,
    pub unified_diff: &'a str,
    pub extra_files: &'a [FileDelta],
    pub apply_unified_diff: bool,
}

/// Ephemeral virtual workspace materialized from a base repo + unified diff + extra deltas.
pub struct VirtualWorkspace {
    _dir: TempDir,
    pub root: PathBuf,
    pub virtual_tree_hash: String,
    pub touched_paths: Vec<String>,
    pub initial_index: WorkspaceFileIndex,
    pub extra_file_preimages: BTreeMap<String, Vec<u8>>,
}

impl VirtualWorkspace {
    /// Materializes a virtual workspace at the exact `base_commit` (via `git archive` when
    /// `base_repo` is a Git repository, or `copy_tree` fallback) and applies `unified_diff` +
    /// `extra_files`. This guarantees dirty local working trees never double-apply patches.
    pub fn materialize(
        base_repo: Option<&Path>,
        base_commit: &str,
        unified_diff: &str,
        extra_files: &[FileDelta],
    ) -> Result<Self, PatchError> {
        Self::materialize_with_options(base_repo, base_commit, unified_diff, extra_files, true)
    }

    /// Materializes a virtual workspace with optional `unified_diff` application (`apply_unified_diff = false`
    /// extracts `base_commit` directly when `base_commit` already includes the diff, e.g. PR head SHAs, while
    /// still parsing `touched_paths` from `unified_diff`).
    pub fn materialize_with_options(
        base_repo: Option<&Path>,
        base_commit: &str,
        unified_diff: &str,
        extra_files: &[FileDelta],
        apply_unified_diff: bool,
    ) -> Result<Self, PatchError> {
        Self::materialize_with_provider(
            base_repo,
            base_commit,
            unified_diff,
            extra_files,
            apply_unified_diff,
            global_workspace_provider(),
        )
    }

    /// Materializes a virtual workspace using a custom [`WorkspaceProvider`].
    pub fn materialize_with_provider(
        base_repo: Option<&Path>,
        base_commit: &str,
        unified_diff: &str,
        extra_files: &[FileDelta],
        apply_unified_diff: bool,
        provider: &dyn WorkspaceProvider,
    ) -> Result<Self, PatchError> {
        let single = [StackPatch {
            patch_id: "",
            unified_diff,
            extra_files,
            apply_unified_diff,
        }];
        Self::materialize_layers_with_provider(base_repo, base_commit, &single, false, provider)
    }

    /// Materializes an ordered stack of patch layers `[P1, ..., Pk]` over a single extracted base.
    pub fn materialize_stack(
        base_repo: Option<&Path>,
        base_commit: &str,
        layers: &[StackPatch<'_>],
    ) -> Result<Self, PatchError> {
        Self::materialize_stack_with_provider(
            base_repo,
            base_commit,
            layers,
            global_workspace_provider(),
        )
    }

    /// Materializes an ordered stack of patch layers using a custom [`WorkspaceProvider`].
    pub fn materialize_stack_with_provider(
        base_repo: Option<&Path>,
        base_commit: &str,
        layers: &[StackPatch<'_>],
        provider: &dyn WorkspaceProvider,
    ) -> Result<Self, PatchError> {
        Self::materialize_layers_with_provider(base_repo, base_commit, layers, true, provider)
    }

    fn materialize_layers_with_provider(
        base_repo: Option<&Path>,
        base_commit: &str,
        layers: &[StackPatch<'_>],
        is_stack: bool,
        provider: &dyn WorkspaceProvider,
    ) -> Result<Self, PatchError> {
        if !base_commit.is_empty() {
            validate_base_commit(base_commit)?;
        }

        let dir = TempDir::new()?;
        let root = dir.path().to_path_buf();
        let mut touched_paths = Vec::new();
        let mut index_refresh_paths = Vec::new();
        let mut extra_file_preimages = BTreeMap::new();
        let mut extracted_git_base: Option<&Path> = None;
        let mut incremental_index: Option<WorkspaceFileIndex>;

        if let Some(base) = base_repo
            && base.exists()
        {
            let provided = provider.materialize_base(base, base_commit, &root)?;
            if provided.extracted_via_git {
                extracted_git_base = Some(base);
            }
            incremental_index = provided.base_index;
        } else {
            incremental_index = Some(WorkspaceFileIndex::default());
        }

        validate_workspace_symlinks(&root)?;

        let ws_cap_dir = cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority())?;
        let mut base_extra_preimages: HashMap<String, Option<Vec<u8>>> = HashMap::new();
        let mut diff_parse_incomplete = false;

        for layer in layers {
            if !layer.unified_diff.trim().is_empty() {
                let diff_paths = extract_touched_paths_from_diff(layer.unified_diff);
                if layer.apply_unified_diff {
                    if diff_paths.is_empty()
                        || diff_paths.iter().any(|p| {
                            p.contains('\u{FFFD}')
                                || crate::boundary::WorkspaceRelPath::parse(p).is_err()
                        })
                    {
                        diff_parse_incomplete = true;
                    }
                    index_refresh_paths.extend(diff_paths.iter().cloned());
                }
                touched_paths.extend(diff_paths);

                if layer.apply_unified_diff {
                    if contains_git_binary_patch(layer.unified_diff) {
                        return Err(PatchError::GitApplyFailed(
                            "GIT binary patches are not permitted; use extra_files instead".into(),
                        ));
                    }
                    let mut patch_tmp = tempfile::NamedTempFile::new()?;
                    let mut patch_bytes = layer.unified_diff.as_bytes().to_vec();
                    if !layer.unified_diff.ends_with('\n') {
                        patch_bytes.push(b'\n');
                    }
                    patch_tmp.write_all(&patch_bytes)?;
                    patch_tmp.flush()?;
                    let out = run_command_with_timeout(
                        git_command(&root)
                            .arg("apply")
                            .arg("--whitespace=nowarn")
                            .arg(patch_tmp.path()),
                        DEFAULT_GIT_LOCAL_TIMEOUT,
                        DEFAULT_GIT_MAX_STDOUT_BYTES,
                        DEFAULT_GIT_MAX_STDERR_BYTES,
                    )?;
                    if !out.status.success() {
                        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                        if is_stack {
                            return Err(PatchError::StackConflict {
                                patch_id: layer.patch_id.to_string(),
                                reason: stderr,
                            });
                        }
                        return Err(PatchError::GitApplyFailed(stderr));
                    }
                }
            }

            validate_workspace_symlinks(&root)?;

            for delta in layer.extra_files {
                let rel = validate_rel_workspace_path(&delta.path)?;
                ensure_no_symlink_in_path(&root, &rel, matches!(delta.op, FileDeltaOp::Upsert))?;
                let norm_key = rel.to_string_lossy().to_string();
                let orig_bytes = match base_extra_preimages.get(&norm_key) {
                    Some(cached) => cached.clone(),
                    None => {
                        let loaded = if let Ok(meta) = ws_cap_dir.symlink_metadata(&rel)
                            && meta.is_file()
                        {
                            Some(ws_cap_dir.read(&rel)?)
                        } else {
                            None
                        };
                        base_extra_preimages.insert(norm_key.clone(), loaded.clone());
                        loaded
                    }
                };
                if let Some(bytes) = orig_bytes {
                    extra_file_preimages
                        .entry(norm_key.clone())
                        .or_insert_with(|| bytes.clone());
                    extra_file_preimages
                        .entry(delta.path.clone())
                        .or_insert(bytes);
                }
                touched_paths.push(norm_key.clone());
                index_refresh_paths.push(norm_key);
                match delta.op {
                    FileDeltaOp::Upsert => {
                        write_confined_file(&ws_cap_dir, &rel, &delta.content, delta.mode)?;
                    }
                    FileDeltaOp::Delete => {
                        if let Ok(meta) = ws_cap_dir.symlink_metadata(&rel)
                            && !meta.file_type().is_dir()
                        {
                            ws_cap_dir.remove_file(&rel)?;
                        }
                    }
                }
            }

            if is_stack {
                validate_workspace_symlinks(&root)?;
            }
        }

        // Carry over untracked `.sumex/pipeline.ts` if present locally but not yet committed or supplied in deltas
        if let Some(base) = extracted_git_base
            && !touched_paths.iter().any(|p| is_pipeline_touched_path(p))
            && let Some(bytes) = read_confined_local_pipeline(base)?
        {
            let pipeline_rel = Path::new(".sumex/pipeline.ts");
            ensure_no_symlink_in_path(&root, pipeline_rel, true)?;
            if ws_cap_dir.symlink_metadata(pipeline_rel).is_err() {
                write_confined_file(&ws_cap_dir, pipeline_rel, &bytes, None)?;
                index_refresh_paths.push(".sumex/pipeline.ts".to_string());
            }
        }

        touched_paths.sort();
        touched_paths.dedup();
        let initial_index = match incremental_index.take() {
            Some(mut idx) if !diff_parse_incomplete => {
                if !index_refresh_paths.is_empty() {
                    index_refresh_paths.sort();
                    index_refresh_paths.dedup();
                    idx.refresh_paths(&root, &index_refresh_paths)?;
                }
                idx
            }
            _ => WorkspaceFileIndex::scan(&root)?,
        };
        let virtual_tree_hash = format!("sha256:{}", initial_index.tree_hash());

        Ok(Self {
            _dir: dir,
            root,
            virtual_tree_hash,
            touched_paths,
            initial_index,
            extra_file_preimages,
        })
    }

    /// Computes a deterministic action cache key for a step given its spec and matching inputs.
    pub fn compute_action_key(
        &self,
        step_id: &str,
        command: &[String],
        workdir: &str,
        input_globs: &[String],
    ) -> Result<String, PatchError> {
        WorkspaceFileIndex::scan(&self.root)?.compute_action_key(
            step_id,
            command,
            workdir,
            input_globs,
        )
    }

    /// Computes a deterministic exact action cache key separating self and upstream inputs.
    pub fn compute_scoped_action_key(
        &self,
        inputs: &ActionKeyInputs<'_>,
    ) -> Result<String, PatchError> {
        WorkspaceFileIndex::scan(&self.root)?.compute_scoped_action_key(inputs)
    }

    /// Computes a sound AST Early Cutoff action key separating self-step inputs
    /// (exact bytes) from upstream dependency interface inputs (AST public API signatures).
    pub fn compute_ast_action_key(
        &self,
        inputs: &ActionKeyInputs<'_>,
        enabled_languages: &[String],
    ) -> Result<Option<String>, PatchError> {
        WorkspaceFileIndex::scan(&self.root)?.compute_ast_action_key(
            &self.root,
            inputs,
            enabled_languages,
        )
    }
}
pub(super) fn is_pipeline_touched_path(raw: &str) -> bool {
    crate::boundary::WorkspaceRelPath::parse(raw).is_ok_and(|p| {
        p.as_path()
            .to_string_lossy()
            .eq_ignore_ascii_case(".sumex/pipeline.ts")
    })
}

pub(super) fn read_confined_local_pipeline(base: &Path) -> Result<Option<Vec<u8>>, PatchError> {
    let pipeline_rel = Path::new(".sumex/pipeline.ts");
    ensure_no_symlink_in_path(base, pipeline_rel, true)?;
    let base_cap_dir = cap_std::fs::Dir::open_ambient_dir(base, cap_std::ambient_authority())?;
    let meta = match base_cap_dir.symlink_metadata(pipeline_rel) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() {
        return Err(PatchError::UnsafePath(".sumex/pipeline.ts".into()));
    }
    let file = base_cap_dir.open(pipeline_rel)?.into_std();
    let bytes = read_bounded_file_bytes(file, MAX_LOCAL_PIPELINE_BYTES, ".sumex/pipeline.ts")?;
    Ok(Some(bytes))
}
