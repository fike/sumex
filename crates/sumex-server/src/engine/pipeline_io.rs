// SPDX-License-Identifier: Apache-2.0

use super::types::PatchSubmission;
use anyhow::{Context, Result};
use std::path::Path;
use sumex_core::{CasStore, Stage};
use sumex_distill::DistilledDiagnostics;
use sumex_policy::SecretVault;
use tracing::warn;

pub(crate) fn read_confined_pipeline_ts(ws_root: &Path) -> Result<String> {
    let ws_cap_dir = cap_std::fs::Dir::open_ambient_dir(ws_root, cap_std::ambient_authority())
        .context("open workspace root")?;
    let sumex_meta = match ws_cap_dir.symlink_metadata(".sumex") {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(anyhow::anyhow!(
                "missing .sumex/pipeline.ts in workspace (run `sumex init` or include it in extra_files)"
            ));
        }
        Err(e) => return Err(e).context("inspect .sumex directory"),
    };
    if sumex_meta.file_type().is_symlink() || !sumex_meta.is_dir() {
        anyhow::bail!("refusing symlinked or non-directory .sumex path");
    }
    let sumex_dir = ws_cap_dir
        .open_dir(".sumex")
        .context("open .sumex directory")?;
    let pipe_meta = match sumex_dir.symlink_metadata("pipeline.ts") {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(anyhow::anyhow!(
                "missing .sumex/pipeline.ts in workspace (run `sumex init` or include it in extra_files)"
            ));
        }
        Err(e) => return Err(e).context("inspect .sumex/pipeline.ts"),
    };
    if pipe_meta.file_type().is_symlink() || !pipe_meta.is_file() {
        anyhow::bail!("refusing symlinked or non-regular .sumex/pipeline.ts");
    }
    let max_bytes = sumex_dsl::MAX_PIPELINE_TS_BYTES;
    if pipe_meta.len() > max_bytes as u64 {
        anyhow::bail!(
            ".sumex/pipeline.ts ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            pipe_meta.len()
        );
    }
    let mut file = sumex_dir
        .open("pipeline.ts")
        .context("open .sumex/pipeline.ts")?;
    let mut buf = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(&mut file, max_bytes as u64 + 1),
        &mut buf,
    )
    .context("failed to read .sumex/pipeline.ts")?;
    if buf.len() > max_bytes {
        anyhow::bail!(
            ".sumex/pipeline.ts ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            buf.len()
        );
    }
    String::from_utf8(buf).context(".sumex/pipeline.ts must be valid UTF-8")
}

pub(super) fn is_single_normal_component(seg: &str) -> bool {
    let mut comps = Path::new(seg).components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

pub(super) fn normalize_rel_path_for_check(raw: &str) -> String {
    let mut p = raw.trim().replace('\\', "/");
    while let Some(rest) = p.strip_prefix("./") {
        p = rest.to_string();
    }
    while p.contains("//") {
        p = p.replace("//", "/");
    }
    p.trim_start_matches('/').to_string()
}

pub(super) fn overwrite_trusted_pipeline_ts(ws_root: &Path, trusted_ts: &str) -> Result<()> {
    let sumex_dir = ws_root.join(".sumex");
    if let Ok(meta) = std::fs::symlink_metadata(&sumex_dir)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        std::fs::remove_file(&sumex_dir)?;
    }
    std::fs::create_dir_all(&sumex_dir)?;
    let pipeline_path = sumex_dir.join("pipeline.ts");
    if let Ok(meta) = std::fs::symlink_metadata(&pipeline_path) {
        if meta.file_type().is_symlink() {
            std::fs::remove_file(&pipeline_path)?;
        } else if meta.is_dir() {
            std::fs::remove_dir_all(&pipeline_path)?;
        }
    }
    std::fs::write(&pipeline_path, trusted_ts).context("failed to write trusted .sumex/pipeline.ts")
}

pub(super) fn redact_str_dual(
    secrets: &SecretVault,
    runtime_secrets: &std::sync::RwLock<SecretVault>,
    input: &str,
) -> String {
    let pass1 = {
        let rt = runtime_secrets.read().unwrap_or_else(|p| p.into_inner());
        match rt.redact_cow(input) {
            std::borrow::Cow::Borrowed(_) => None,
            std::borrow::Cow::Owned(s) => Some(s),
        }
    };
    let target = pass1.as_deref().unwrap_or(input);
    secrets.redact_cow(target).into_owned()
}

pub(super) fn redact_bytes_dual(
    secrets: &SecretVault,
    runtime_secrets: &std::sync::RwLock<SecretVault>,
    input: &[u8],
) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    if let Ok(text) = std::str::from_utf8(input) {
        let pass1 = {
            let rt = runtime_secrets.read().unwrap_or_else(|p| p.into_inner());
            match rt.redact_cow(text) {
                std::borrow::Cow::Borrowed(_) => None,
                std::borrow::Cow::Owned(s) => Some(s),
            }
        };
        let target = pass1.as_deref().unwrap_or(text);
        return match secrets.redact_cow(target) {
            std::borrow::Cow::Borrowed(s) => s.as_bytes().to_vec(),
            std::borrow::Cow::Owned(s) => s.into_bytes(),
        };
    }
    let pass1 = runtime_secrets
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .redact_bytes(input);
    secrets.redact_bytes(&pass1)
}

pub(super) fn redact_diagnostics_with(
    diag: &mut DistilledDiagnostics,
    redact: impl Fn(&str) -> String,
) {
    if let Some(ref wd) = diag.workdir {
        diag.workdir = Some(redact(wd));
    }
    for d in &mut diag.diagnostics {
        if let Some(ref code) = d.code {
            d.code = Some(redact(code));
        }
        if let Some(ref file) = d.file {
            d.file = Some(redact(file));
        }
        d.message = redact(&d.message);
        if let Some(ref hint) = d.hint {
            d.hint = Some(redact(hint));
        }
        if let Some(ref sig) = d.symbol_signature {
            d.symbol_signature = Some(redact(sig));
        }
        for line in &mut d.clean_stack_trace {
            *line = redact(line);
        }
        if let Some(ref mut ctx) = d.ast_context {
            ctx.snippet = redact(&ctx.snippet);
            if let Some(ref sym) = ctx.enclosing_symbol {
                ctx.enclosing_symbol = Some(redact(sym));
            }
        }
    }
}

#[cfg(test)]
pub(super) fn redact_diagnostics(diag: &mut DistilledDiagnostics, secrets: &SecretVault) {
    redact_diagnostics_with(diag, |s| secrets.redact_str(s));
}

pub(super) async fn restore_cached_outputs(
    cas: &CasStore,
    ws_root: &Path,
    outputs: &[sumex_core::cas::CachedOutputFile],
) -> Result<bool> {
    if outputs.is_empty() {
        return Ok(true);
    }
    let mut restored = Vec::with_capacity(outputs.len());
    for out_meta in outputs {
        match cas.get_blob(&out_meta.cas_hash).await {
            Ok(bytes) => restored.push(sumex_core::patch::CollectedOutput {
                rel_path: out_meta.path.clone(),
                bytes,
                mode: out_meta.mode,
            }),
            Err(e) => {
                warn!(
                    cas_hash = %out_meta.cas_hash,
                    output = %out_meta.path,
                    error = %e,
                    "cached output blob missing or unreadable in CAS; falling back to cache miss"
                );
                return Ok(false);
            }
        }
    }
    let ws_root_buf = ws_root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        sumex_core::patch::write_declared_outputs(&ws_root_buf, &restored)
    })
    .await
    .map_err(|e| anyhow::anyhow!("write declared outputs task panicked: {e}"))??;
    Ok(true)
}

pub(super) async fn collect_and_store_outputs(
    cas: &CasStore,
    ws_root: &Path,
    outputs: &[String],
) -> Result<Vec<sumex_core::cas::CachedOutputFile>> {
    Ok(collect_and_store_outputs_with_bytes(cas, ws_root, outputs)
        .await?
        .0)
}

pub(super) async fn collect_and_store_outputs_with_bytes(
    cas: &CasStore,
    ws_root: &Path,
    outputs: &[String],
) -> Result<(Vec<sumex_core::cas::CachedOutputFile>, u64)> {
    if outputs.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let ws_root_buf = ws_root.to_path_buf();
    let outputs_owned = outputs.to_vec();
    let collected = tokio::task::spawn_blocking(move || {
        sumex_core::patch::collect_declared_output_files(&ws_root_buf, &outputs_owned)
    })
    .await
    .map_err(|e| anyhow::anyhow!("collect declared outputs task panicked: {e}"))??;
    let mut cached_outputs = Vec::with_capacity(collected.len());
    let mut total_bytes = 0u64;
    for out in collected {
        total_bytes = total_bytes.saturating_add(out.bytes.len() as u64);
        let cas_hash = cas.put_blob(&out.bytes).await?;
        cached_outputs.push(sumex_core::cas::CachedOutputFile {
            path: out.rel_path,
            cas_hash,
            mode: out.mode,
        });
    }
    Ok((cached_outputs, total_bytes))
}

pub(super) fn eval_should_run(
    eval_spec: &sumex_core::EvalSpec,
    dag: &sumex_core::DagSpec,
    sub: &PatchSubmission,
    passed_steps: &std::collections::HashSet<String>,
) -> bool {
    let deps_passed = eval_spec
        .depends_on
        .iter()
        .all(|d| passed_steps.contains(d));
    if !sub.target_steps.is_empty() {
        return deps_passed && sub.target_steps.iter().any(|t| t == &eval_spec.id);
    }
    let stage_allowed = sub.stages.is_empty()
        || sub.stages.contains(&Stage::Eval)
        || if eval_spec.depends_on.is_empty() {
            sub.stages.contains(&Stage::PrePr)
        } else {
            eval_spec.depends_on.iter().any(|d| {
                dag.step_by_id(d)
                    .is_some_and(|s| sub.stages.contains(&s.stage))
            })
        };
    stage_allowed && deps_passed
}
