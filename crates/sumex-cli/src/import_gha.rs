// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

const MAX_MATRIX_COMBINATIONS: usize = 32;
const MAX_STEP_NAME_PREFIX_LEN: usize = 48;
const MAX_TODO_COMMENT_BYTES: usize = 120;
const DEFAULT_TIMEOUT_MS: u64 = 600_000;
const MIN_TIMEOUT_MS: u64 = 1_000;
const MAX_TIMEOUT_MS: u64 = 86_400_000;

const RUNNER_STRIPPED_ENV_VARS: &[&str] = &[
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "SUMEX_AUTH_TOKEN",
    "SUMEX_SECRETS_FILE",
    "SUMEX_GITHUB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "PYPI_TOKEN",
    "VAULT_TOKEN",
    "DATABASE_URL",
    "PGPASSWORD",
    "REDIS_PASSWORD",
    "PATH",
    "HOME",
    "USER",
    "TMPDIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "CARGO_TARGET_DIR",
    "RUSTC_WRAPPER",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "JAVA_TOOL_OPTIONS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "BASH_ENV",
];

const RUNNER_STRIPPED_ENV_PREFIXES: &[&str] = &[
    "SUMEX_SECRET_",
    "SUMEX_GITHUB_",
    "SUMEX_K8S_",
    "SUMEX_EVAL_",
    "GH_",
    "AWS_",
    "AZURE_",
    "GCP_",
    "GOOGLE_",
    "LD_",
    "DYLD_",
    "GIT_CONFIG_",
    "CARGO_REGISTRIES_",
    "SCCACHE_",
];

const SHELL_KEYWORDS_AND_BUILTINS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "for", "in", "do", "done", "while", "until", "case",
    "esac", "function", "select", "time", "coproc", "!", "export", "unset", "set", "shopt",
    "local", "declare", "typeset", "readonly", "cd", "pushd", "popd", "eval", "exec", "source",
    ".", "exit", "return", "break", "continue", "trap", "read", "wait", "shift", "alias",
    "unalias", "ulimit", "umask", "builtin", "command", "let", "test", "[", "[[",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum ContinueOnError {
    Unset,
    Static(bool),
    Dynamic(String),
}

/// Summary returned after converting or writing a GitHub Actions workflow.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub step_count: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepLang {
    Unknown,
    Rust,
    TypeScript,
    JavaScript,
    Go,
    Python,
    JavaMaven,
    JavaGradle,
}

#[derive(Debug)]
struct ImportedStep {
    id: String,
    name: String,
    commands: Vec<Vec<String>>,
    env: BTreeMap<String, String>,
    workdir: Option<String>,
    depends_on: Vec<String>,
    env_allowlist: Vec<String>,
    distiller: &'static str,
    stage: Option<&'static str>,
    blocking: bool,
    requested_continue_on_error: bool,
    vcpus: u32,
    memory_mb: u64,
    timeout_ms: u64,
    lang: StepLang,
    todo_comments: Vec<String>,
}

#[derive(Debug)]
struct PreparedJob {
    job_id: String,
    raw_needs: Vec<String>,
    branches: Vec<Vec<ImportedStep>>,
    terminal_step_ids: Vec<String>,
}

/// Parses a GitHub Actions workflow YAML string and returns the rendered `.sumex/pipeline.ts`
/// source together with the number of imported steps.
pub fn convert_github_actions_yaml(raw: &str) -> Result<(String, usize)> {
    let (ts, report) = convert_github_actions_yaml_report(raw)?;
    Ok((ts, report.step_count))
}

/// Parses a GitHub Actions workflow YAML string and returns the rendered `.sumex/pipeline.ts`
/// source together with the imported step count and compatibility warnings.
pub fn convert_github_actions_yaml_report(raw: &str) -> Result<(String, ImportReport)> {
    convert_github_actions_yaml_with_label(raw, "<memory>")
}

/// Parses a GitHub Actions workflow YAML (`.github/workflows/ci.yml`) and generates
/// a Sumex `.sumex/pipeline.ts`, refusing symlinks and existing files unless `force` is set.
pub fn import_github_actions(workflow_path: &Path, out_path: &Path) -> Result<usize> {
    Ok(import_github_actions_with_options(workflow_path, out_path, false)?.step_count)
}

/// Parses a GitHub Actions workflow YAML and writes `.sumex/pipeline.ts` with explicit overwrite
/// control and compatibility warnings for skipped or non-POSIX workflow features.
pub fn import_github_actions_with_options(
    workflow_path: &Path,
    out_path: &Path,
    force: bool,
) -> Result<ImportReport> {
    let raw = std::fs::read_to_string(workflow_path)
        .with_context(|| format!("failed to read {}", workflow_path.display()))?;
    let label = workflow_path.display().to_string();
    let (ts, report) = convert_github_actions_yaml_with_label(&raw, &label)?;
    write_output_file(out_path, &ts, force)?;
    Ok(report)
}

fn convert_github_actions_yaml_with_label(
    raw: &str,
    source_label: &str,
) -> Result<(String, ImportReport)> {
    let doc: Value =
        serde_saphyr::from_str(raw).with_context(|| format!("invalid YAML in {source_label}"))?;
    let mut warnings: Vec<String> = Vec::new();

    let wf_name = doc
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("imported-gha-ci");

    let on_val = doc.get("on").or_else(|| doc.get("true"));
    let schedule_entries = on_val
        .and_then(|o| o.get("schedule"))
        .and_then(|s| s.as_array());
    if let Some(seq) = schedule_entries
        && seq.len() > 1
    {
        warnings.push(format!(
            "workflow defines {} cron schedule entries; only the first schedule was imported",
            seq.len()
        ));
    }
    let mut cron_schedule = schedule_entries
        .and_then(|seq| seq.first())
        .and_then(|first| first.get("cron"))
        .and_then(|c| c.as_str())
        .map(str::trim)
        .filter(|c| !c.is_empty());
    if let Some(expr) = cron_schedule
        && let Err(e) = sumex_core::CronSchedule::parse(expr)
    {
        warnings.push(format!(
            "workflow cron schedule '{expr}' is invalid ({e}); omitted"
        ));
        cron_schedule = None;
    }

    let mut pipeline_note: Option<String> = None;
    let mut default_step_stage: Option<&'static str> = None;
    if cron_schedule.is_some()
        && let Some(on_map) = on_val.and_then(Value::as_object)
    {
        let other_triggers: Vec<&str> = on_map
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "schedule")
            .collect();
        let has_workflow_dispatch = other_triggers.contains(&"workflow_dispatch");
        if other_triggers.iter().all(|k| *k == "workflow_dispatch") {
            default_step_stage = Some("scheduled");
            if has_workflow_dispatch {
                warnings.push(
                    "workflow combines 'schedule' with 'workflow_dispatch'; assigned stage: \"scheduled\" to imported steps"
                        .to_string(),
                );
            }
        } else {
            let clean_triggers: Vec<String> = other_triggers
                .iter()
                .map(|k| sanitize_single_line_comment(k))
                .collect();
            let note = format!(
                "workflow combines 'schedule' with other triggers ({}); kept default stage \"pre_pr\" — assign stage: \"scheduled\" to cron-only steps manually",
                clean_triggers.join(", ")
            );
            warnings.push(note.clone());
            pipeline_note = Some(note);
        }
    } else if cron_schedule.is_none()
        && let Some(on_map) = on_val.and_then(Value::as_object)
        && let Some(push_val) = on_map.get("push")
        && push_is_tags_only(push_val)
    {
        let other_triggers: Vec<&str> = on_map
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "push")
            .collect();
        let has_workflow_dispatch = other_triggers.contains(&"workflow_dispatch");
        if other_triggers.iter().all(|k| *k == "workflow_dispatch") {
            default_step_stage = Some("release");
            if has_workflow_dispatch {
                warnings.push(
                    "workflow combines tag-only 'push.tags' with 'workflow_dispatch'; assigned stage: \"release\" to imported steps"
                        .to_string(),
                );
            }
        }
    }

    let jobs = doc
        .get("jobs")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow::anyhow!("workflow has no 'jobs' section"))?;

    let wf_workdir = get_defaults_run_str(&doc, "working-directory");
    let wf_shell = get_defaults_run_str(&doc, "shell");
    let wf_env = extract_env_map(doc.get("env"));

    // Pass 1: Prepare all jobs and assign globally unique step IDs once so `depends_on`
    // and `step(id, ...)` can never diverge.
    let mut used_ids: HashSet<String> = HashSet::new();
    let mut prepared_jobs: Vec<PreparedJob> = Vec::with_capacity(jobs.len());

    for (job_id, job_val) in jobs {
        let raw_needs = parse_needs(job_val.get("needs"));
        if let Some(reusable) = job_val.get("uses").and_then(Value::as_str) {
            warnings.push(format!(
                "job '{job_id}' calls reusable workflow '{reusable}' (uses:); skipped"
            ));
        }
        if job_val.get("if").is_some() {
            warnings.push(format!(
                "job '{job_id}' has an 'if:' condition that is not converted; review stage/triggers manually"
            ));
        }
        if job_val
            .get("services")
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty())
        {
            warnings.push(format!(
                "job '{job_id}' declares 'services:' containers that were not imported"
            ));
        }
        let job_continue_on_error = job_val.get("continue-on-error");
        let job_timeout_ms = parse_timeout_minutes(
            job_val.get("timeout-minutes"),
            &format!("job '{job_id}'"),
            &mut warnings,
        );
        let job_workdir =
            get_defaults_run_str(job_val, "working-directory").or_else(|| wf_workdir.clone());
        let job_shell = get_defaults_run_str(job_val, "shell").or_else(|| wf_shell.clone());
        let job_env = merge_env(&wf_env, extract_env_map(job_val.get("env")));

        let mut skipped_uses: Vec<String> = Vec::new();
        let run_steps: Vec<&Value> = job_val
            .get("steps")
            .and_then(|s| s.as_array())
            .map(|steps| {
                let mut kept = Vec::new();
                for s in steps {
                    if s.get("run").and_then(Value::as_str).is_some() {
                        kept.push(s);
                    } else if let Some(u) = s.get("uses").and_then(Value::as_str) {
                        skipped_uses.push(u.to_string());
                    }
                }
                kept
            })
            .unwrap_or_default();
        if !skipped_uses.is_empty() {
            warnings.push(format!(
                "job '{job_id}' skipped {} 'uses:' step(s) ({}); Sumex handles workspaces and caching natively",
                skipped_uses.len(),
                skipped_uses.join(", ")
            ));
        }

        if run_steps.is_empty() {
            prepared_jobs.push(PreparedJob {
                job_id: job_id.clone(),
                raw_needs,
                branches: Vec::new(),
                terminal_step_ids: Vec::new(),
            });
            continue;
        }

        let (has_matrix, matrix_rows, matrix_truncated) = expand_strategy_matrix(job_val);
        if matrix_truncated {
            warnings.push(format!(
                "job '{job_id}' strategy.matrix exceeded {MAX_MATRIX_COMBINATIONS} combinations and was truncated"
            ));
        }
        let multi_matrix = matrix_rows.len() > 1;
        let mut branches = Vec::with_capacity(matrix_rows.len());
        let mut terminal_step_ids = Vec::with_capacity(matrix_rows.len());

        let mut warned_job_dynamic_coe = false;
        for (branch_idx, row) in matrix_rows.iter().enumerate() {
            let job_coe = parse_continue_on_error(job_continue_on_error, row, has_matrix);
            if let ContinueOnError::Dynamic(ref expr) = job_coe
                && !warned_job_dynamic_coe
            {
                warnings.push(format!(
                    "job '{job_id}' has dynamic 'continue-on-error' expression '{expr}' that is not converted; keeping blocking: true"
                ));
                warned_job_dynamic_coe = true;
            }
            let mut branch = Vec::with_capacity(run_steps.len());
            let mut idx = 0usize;
            for s in &run_steps {
                let Some(run_raw) = s.get("run").and_then(|r| r.as_str()) else {
                    continue;
                };
                idx += 1;

                let raw_name = s
                    .get("name")
                    .and_then(|n| n.as_str())
                    .map(str::trim)
                    .filter(|n| !n.is_empty());
                let resolved_name =
                    raw_name.map(|n| substitute_matrix_exprs(n, row, has_matrix, false));
                let display_name = resolved_name
                    .as_deref()
                    .filter(|n| !n.is_empty())
                    .unwrap_or("run")
                    .to_string();

                let mut base_id = make_step_id(job_id, resolved_name.as_deref(), idx);
                if multi_matrix
                    && raw_name.is_none_or(|n| !contains_matrix_expr(n))
                    && !row.is_empty()
                {
                    let suffix = slugify(&row.values().cloned().collect::<Vec<_>>().join("-"));
                    if !suffix.is_empty() {
                        base_id = format!("{base_id}-{suffix}");
                    }
                }
                let id = allocate_unique_step_id(&base_id, &mut used_ids);

                if branch_idx == 0 && s.get("if").is_some() {
                    warnings.push(format!(
                        "step '{id}' has an 'if:' condition that is not converted; review manually"
                    ));
                }
                let step_coe = parse_continue_on_error(s.get("continue-on-error"), row, has_matrix);
                let requested_continue_on_error = match step_coe {
                    ContinueOnError::Static(b) => b,
                    ContinueOnError::Dynamic(expr) => {
                        warnings.push(format!(
                            "step '{id}' has dynamic 'continue-on-error' expression '{expr}' that is not converted; keeping blocking: true"
                        ));
                        false
                    }
                    ContinueOnError::Unset => matches!(job_coe, ContinueOnError::Static(true)),
                };

                let step_timeout_ms = parse_timeout_minutes(
                    s.get("timeout-minutes"),
                    &format!("step '{id}'"),
                    &mut warnings,
                )
                .or(job_timeout_ms)
                .unwrap_or(DEFAULT_TIMEOUT_MS);

                let resolved_run = substitute_matrix_exprs(run_raw, row, has_matrix, true)
                    .trim()
                    .to_string();
                let raw_workdir = s
                    .get("working-directory")
                    .and_then(|w| w.as_str())
                    .map(String::from)
                    .or_else(|| job_workdir.clone());
                let workdir = raw_workdir
                    .map(|w| substitute_matrix_exprs(&w, row, has_matrix, false))
                    .map(|w| w.trim().to_string())
                    .filter(|w| !w.is_empty());

                let raw_shell = s
                    .get("shell")
                    .and_then(|sh| sh.as_str())
                    .map(String::from)
                    .or_else(|| job_shell.clone());
                let shell = raw_shell
                    .map(|sh| substitute_matrix_exprs(&sh, row, has_matrix, false))
                    .map(|sh| sh.trim().to_string())
                    .filter(|sh| !sh.is_empty());

                let step_env_raw = merge_env(&job_env, extract_env_map(s.get("env")));
                let mut step_env = BTreeMap::new();
                for (k, v) in step_env_raw {
                    let rk = substitute_matrix_exprs(&k, row, has_matrix, false);
                    let rv = substitute_matrix_exprs(&v, row, has_matrix, true);
                    step_env.insert(rk, rv);
                }

                let mut unsupported_exprs: Vec<String> = Vec::new();
                collect_unsupported_gha_exprs(&resolved_run, &mut unsupported_exprs);
                for val in step_env.values() {
                    collect_unsupported_gha_exprs(val, &mut unsupported_exprs);
                }
                if let Some(wd) = workdir.as_deref() {
                    collect_unsupported_gha_exprs(wd, &mut unsupported_exprs);
                }
                let mut todo_comments = Vec::new();
                for expr in unsupported_exprs {
                    let clean_expr = sanitize_single_line_comment(&expr);
                    warnings.push(format!(
                        "step '{id}' contains unsupported GitHub Actions expression '${{{{ {clean_expr} }}}}' — manual migration required"
                    ));
                    todo_comments.push(format!(
                        "unsupported GitHub Actions expression '${{{{ {clean_expr} }}}}' — replace manually"
                    ));
                }

                let (lang, distiller) = detect_step_toolchain(&resolved_run);
                let is_rust = lang == StepLang::Rust;
                let (vcpus, memory_mb) = resources_for_lang(lang);

                let (commands, static_env, env_allowlist) = build_step_commands_and_env(
                    &id,
                    &resolved_run,
                    shell.as_deref(),
                    &step_env,
                    is_rust,
                    vcpus,
                    &mut warnings,
                );

                branch.push(ImportedStep {
                    id,
                    name: display_name,
                    commands,
                    env: static_env,
                    workdir,
                    depends_on: Vec::new(),
                    env_allowlist,
                    distiller,
                    stage: default_step_stage,
                    blocking: true,
                    requested_continue_on_error,
                    vcpus,
                    memory_mb,
                    timeout_ms: step_timeout_ms,
                    lang,
                    todo_comments,
                });
            }
            if let Some(last) = branch.last() {
                terminal_step_ids.push(last.id.clone());
            }
            branches.push(branch);
        }

        prepared_jobs.push(PreparedJob {
            job_id: job_id.clone(),
            raw_needs,
            branches,
            terminal_step_ids,
        });
    }

    // Pass 2: Wire transitive `needs:` across `uses:`-only jobs and sequential intra-branch deps.
    let job_index: HashMap<String, Vec<String>> = prepared_jobs
        .iter()
        .map(|j| (j.job_id.clone(), j.raw_needs.clone()))
        .collect();
    let terminal_index: HashMap<String, Vec<String>> = prepared_jobs
        .iter()
        .map(|j| (j.job_id.clone(), j.terminal_step_ids.clone()))
        .collect();

    let mut imported: Vec<ImportedStep> = Vec::new();
    for job in prepared_jobs {
        let mut needs_deps = Vec::new();
        let mut seen_deps = HashSet::new();
        for need in &job.raw_needs {
            let mut active = HashSet::new();
            active.insert(job.job_id.clone());
            for dep in resolve_job_terminal_steps(need, &job_index, &terminal_index, &mut active) {
                if seen_deps.insert(dep.clone()) {
                    needs_deps.push(dep);
                }
            }
        }

        for branch in job.branches {
            let mut prev_step_in_branch: Option<String> = None;
            for mut st in branch {
                st.depends_on = if let Some(prev) = &prev_step_in_branch {
                    vec![prev.clone()]
                } else {
                    needs_deps
                        .iter()
                        .filter(|d| *d != &st.id)
                        .cloned()
                        .collect()
                };
                prev_step_in_branch = Some(st.id.clone());
                imported.push(st);
            }
        }
    }

    if imported.is_empty() {
        anyhow::bail!("no executable `run:` steps found in {source_label}");
    }

    let depended_on: HashSet<String> = imported
        .iter()
        .flat_map(|st| st.depends_on.iter().cloned())
        .collect();
    for st in &mut imported {
        if st.requested_continue_on_error {
            if depended_on.contains(&st.id) {
                warnings.push(format!(
                    "step '{}' sets 'continue-on-error: true' but has downstream dependents; keeping blocking: true",
                    st.id
                ));
            } else {
                st.blocking = false;
            }
        }
    }

    let ts = render_pipeline_ts(wf_name, cron_schedule, pipeline_note.as_deref(), &imported)?;
    Ok((
        ts,
        ImportReport {
            step_count: imported.len(),
            warnings,
        },
    ))
}

fn check_relative_symlink_containment(out_path: &Path) -> Result<()> {
    let cwd = std::env::current_dir().context("failed resolving current working directory")?;
    check_relative_symlink_containment_in(&cwd, out_path)
}

fn check_relative_symlink_containment_in(base: &Path, out_path: &Path) -> Result<()> {
    let canon_base = std::fs::canonicalize(base)
        .with_context(|| format!("failed canonicalizing {}", base.display()))?;
    let mut cur: PathBuf = base.to_path_buf();
    let components: Vec<Component<'_>> = out_path.components().collect();
    let last_idx = components.len().saturating_sub(1);
    for (idx, comp) in components.iter().enumerate() {
        let is_last = idx == last_idx;
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if is_last {
                            anyhow::bail!("refusing symlink at output path {}", out_path.display());
                        }
                        let canon_cur = std::fs::canonicalize(&cur).with_context(|| {
                            format!("refusing broken symlink at {}", cur.display())
                        })?;
                        if !canon_cur.starts_with(&canon_base) {
                            anyhow::bail!(
                                "refusing symlink escaping {}: {} -> {}",
                                canon_base.display(),
                                cur.display(),
                                canon_cur.display()
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("failed inspecting {}", cur.display()));
                    }
                }
            }
            Component::ParentDir => {
                cur.push(comp);
            }
            _ => {}
        }
    }
    Ok(())
}

fn write_output_file(out_path: &Path, contents: &str, force: bool) -> Result<()> {
    if out_path.is_relative() {
        check_relative_symlink_containment(out_path)?;
    } else if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() => {
                anyhow::bail!("refusing symlinked parent directory {}", parent.display());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| format!("failed inspecting {}", parent.display()));
            }
        }
    }

    match std::fs::symlink_metadata(out_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!("refusing symlink at output path {}", out_path.display());
            }
            if meta.is_dir() {
                anyhow::bail!("output path {} is a directory", out_path.display());
            }
            if !force {
                anyhow::bail!(
                    "refusing to overwrite existing file {} (pass --force to overwrite)",
                    out_path.display()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("failed inspecting {}", out_path.display()));
        }
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(out_path, contents)?;
    Ok(())
}

fn render_pipeline_ts(
    wf_name: &str,
    cron_schedule: Option<&str>,
    pipeline_note: Option<&str>,
    imported: &[ImportedStep],
) -> Result<String> {
    let mut ts = String::new();
    ts.push_str("// Auto-imported from GitHub Actions via `sumex import-gha`\n");
    ts.push_str("import { definePipeline, step } from \"@sumex/sdk\";\n\n");
    if let Some(note) = pipeline_note {
        ts.push_str(&format!("// NOTE(import-gha): {note}\n"));
    }
    ts.push_str(&format!(
        "export default definePipeline({{\n  name: {},\n",
        serde_json::to_string(wf_name)?
    ));
    if let Some(cron) = cron_schedule {
        ts.push_str(&format!(
            "  schedule: {{ cron: {} }},\n",
            serde_json::to_string(cron)?
        ));
    }
    ts.push_str("  steps: [\n");

    for st in imported {
        for todo in &st.todo_comments {
            ts.push_str(&format!("    // TODO(import-gha): {todo}\n"));
        }
        ts.push_str(&format!(
            "    step({}, {{\n",
            serde_json::to_string(&st.id)?
        ));
        ts.push_str(&format!(
            "      name: {},\n",
            serde_json::to_string(&st.name)?
        ));
        if !st.depends_on.is_empty() {
            ts.push_str(&format!(
                "      depends_on: {},\n",
                serde_json::to_string(&st.depends_on)?
            ));
        }
        if let Some(wd) = &st.workdir {
            ts.push_str(&format!("      workdir: {},\n", serde_json::to_string(wd)?));
        }
        if st.commands.len() == 1
            && let Some(single) = st.commands.first()
        {
            ts.push_str(&format!(
                "      command: {},\n",
                serde_json::to_string(single)?
            ));
        } else {
            ts.push_str(&format!(
                "      commands: {},\n",
                serde_json::to_string(&st.commands)?
            ));
        }
        if !st.env.is_empty() {
            ts.push_str(&format!(
                "      env: {},\n",
                serde_json::to_string(&st.env)?
            ));
        }
        let inputs_line = match st.lang {
            StepLang::Rust => Some(
                "      inputs: [\"Cargo.toml\", \"**/Cargo.toml\", \"Cargo.lock\", \"**/*.rs\"],\n",
            ),
            StepLang::TypeScript => Some(
                "      inputs: [\"package.json\", \"**/package.json\", \"tsconfig.json\", \"**/tsconfig.json\", \"**/*.ts\", \"**/*.tsx\"],\n",
            ),
            StepLang::JavaScript => Some(
                "      inputs: [\"package.json\", \"**/package.json\", \"**/*.js\", \"**/*.mjs\", \"**/*.cjs\"],\n",
            ),
            StepLang::Go => Some("      inputs: [\"go.mod\", \"go.sum\", \"**/*.go\"],\n"),
            StepLang::Python => Some(
                "      inputs: [\"pyproject.toml\", \"requirements.txt\", \"**/*.py\", \"**/*.pyi\"],\n",
            ),
            StepLang::JavaMaven => {
                Some("      inputs: [\"pom.xml\", \"**/pom.xml\", \"**/*.java\"],\n")
            }
            StepLang::JavaGradle => Some(
                "      inputs: [\"build.gradle\", \"build.gradle.kts\", \"settings.gradle\", \"settings.gradle.kts\", \"**/*.java\", \"**/*.kt\"],\n",
            ),
            StepLang::Unknown => None,
        };
        if let Some(line) = inputs_line {
            ts.push_str(line);
        }
        if !st.env_allowlist.is_empty() {
            ts.push_str(&format!(
                "      env_allowlist: {},\n",
                serde_json::to_string(&st.env_allowlist)?
            ));
        }
        ts.push_str(&format!(
            "      distiller: {},\n",
            serde_json::to_string(st.distiller)?
        ));
        if let Some(stage) = st.stage {
            ts.push_str(&format!(
                "      stage: {},\n",
                serde_json::to_string(stage)?
            ));
        }
        if !st.blocking {
            ts.push_str("      blocking: false,\n");
        }
        ts.push_str(&format!(
            "      resources: {{ vcpus: {}, memory_mb: {}, timeout_ms: {} }},\n",
            st.vcpus, st.memory_mb, st.timeout_ms
        ));
        ts.push_str("    }),\n");
    }

    ts.push_str("  ],\n});\n");
    Ok(ts)
}

fn get_defaults_run_str(obj: &Value, key: &str) -> Option<String> {
    obj.get("defaults")
        .and_then(|d| d.get("run"))
        .and_then(|r| r.get(key))
        .and_then(|v| v.as_str())
        .map(String::from)
}

fn parse_needs(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(seq)) => seq
            .iter()
            .filter_map(|v| v.as_str())
            .map(String::from)
            .collect(),
        _ => Vec::new(),
    }
}

fn resolve_job_terminal_steps(
    job_id: &str,
    job_needs: &HashMap<String, Vec<String>>,
    terminal_steps: &HashMap<String, Vec<String>>,
    active_stack: &mut HashSet<String>,
) -> Vec<String> {
    if !active_stack.insert(job_id.to_string()) {
        return Vec::new();
    }
    let out = if let Some(terms) = terminal_steps.get(job_id)
        && !terms.is_empty()
    {
        terms.clone()
    } else if let Some(needs) = job_needs.get(job_id) {
        let mut transitive = Vec::new();
        let mut seen = HashSet::new();
        for need in needs {
            for dep in resolve_job_terminal_steps(need, job_needs, terminal_steps, active_stack) {
                if seen.insert(dep.clone()) {
                    transitive.push(dep);
                }
            }
        }
        transitive
    } else {
        Vec::new()
    };
    active_stack.remove(job_id);
    out
}

fn scalar_to_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn extract_env_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(obj) = val.and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = scalar_to_string(v) {
                map.insert(k.clone(), s);
            }
        }
    }
    map
}

fn merge_env(
    base: &BTreeMap<String, String>,
    overlay: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = base.clone();
    for (k, v) in overlay {
        merged.insert(k, v);
    }
    merged
}

fn resources_for_lang(lang: StepLang) -> (u32, u64) {
    match lang {
        StepLang::Rust | StepLang::JavaMaven | StepLang::JavaGradle => (4, 4096),
        StepLang::TypeScript | StepLang::JavaScript | StepLang::Go | StepLang::Python => (2, 2048),
        StepLang::Unknown => (1, 512),
    }
}

fn sanitize_single_line_comment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let end = collapsed.floor_char_boundary(MAX_TODO_COMMENT_BYTES);
    collapsed.get(..end).unwrap_or(&collapsed).to_string()
}

fn push_is_tags_only(push_val: &Value) -> bool {
    let Some(map) = push_val.as_object() else {
        return false;
    };
    if map.contains_key("branches") || map.contains_key("branches-ignore") {
        return false;
    }
    match map.get("tags") {
        Some(Value::Array(items)) => items
            .iter()
            .any(|v| v.as_str().is_some_and(|s| !s.trim().is_empty())),
        Some(Value::String(s)) => !s.trim().is_empty(),
        _ => false,
    }
}

fn is_runner_stripped_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    RUNNER_STRIPPED_ENV_VARS.contains(&upper.as_str())
        || RUNNER_STRIPPED_ENV_PREFIXES
            .iter()
            .any(|p| upper.starts_with(p))
}

fn parse_continue_on_error(
    val: Option<&Value>,
    row: &BTreeMap<String, String>,
    has_matrix: bool,
) -> ContinueOnError {
    match val {
        Some(Value::Bool(b)) => ContinueOnError::Static(*b),
        Some(Value::String(s)) => {
            let resolved = substitute_matrix_exprs(s, row, has_matrix, false);
            let trimmed = resolved.trim();
            if trimmed.is_empty() {
                ContinueOnError::Unset
            } else if trimmed.eq_ignore_ascii_case("true") {
                ContinueOnError::Static(true)
            } else if trimmed.eq_ignore_ascii_case("false") {
                ContinueOnError::Static(false)
            } else {
                ContinueOnError::Dynamic(trimmed.to_string())
            }
        }
        _ => ContinueOnError::Unset,
    }
}

fn parse_timeout_minutes(
    val: Option<&Value>,
    context_label: &str,
    warnings: &mut Vec<String>,
) -> Option<u64> {
    let raw = match val? {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => match s.trim().parse::<f64>() {
            Ok(parsed) => parsed,
            Err(_) => {
                warnings.push(format!(
                    "{context_label} has non-numeric timeout-minutes '{s}'; using default"
                ));
                return None;
            }
        },
        _ => {
            warnings.push(format!(
                "{context_label} has unsupported timeout-minutes value; using default"
            ));
            return None;
        }
    };
    if !raw.is_finite() || raw <= 0.0 {
        warnings.push(format!(
            "{context_label} has invalid timeout-minutes '{raw}'; using default"
        ));
        return None;
    }
    let ms = raw * 60_000.0;
    if ms < MIN_TIMEOUT_MS as f64 {
        warnings.push(format!(
            "{context_label} timeout-minutes '{raw}' clamped to minimum {MIN_TIMEOUT_MS} ms"
        ));
        return Some(MIN_TIMEOUT_MS);
    }
    if ms > MAX_TIMEOUT_MS as f64 {
        warnings.push(format!(
            "{context_label} timeout-minutes '{raw}' clamped to maximum {MAX_TIMEOUT_MS} ms"
        ));
        return Some(MAX_TIMEOUT_MS);
    }
    Some(ms.round() as u64)
}

fn strip_shell_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_ws = true;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            prev_ws = false;
            continue;
        }
        match ch {
            '\\' if !in_single => {
                escaped = true;
                prev_ws = false;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                prev_ws = false;
            }
            '"' if !in_single => {
                in_double = !in_double;
                prev_ws = false;
            }
            '#' if !in_single && !in_double && prev_ws => {
                return line.get(..idx).unwrap_or(line);
            }
            c if c.is_ascii_whitespace() => {
                prev_ws = true;
            }
            _ => {
                prev_ws = false;
            }
        }
    }
    line
}

fn split_shell_commands(script: &str) -> Vec<String> {
    let mut segments = Vec::new();
    for raw_line in script.lines() {
        let line = strip_shell_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let mut cur = String::new();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            if escaped {
                cur.push(ch);
                escaped = false;
                continue;
            }
            match ch {
                '\\' if !in_single => {
                    cur.push(ch);
                    escaped = true;
                }
                '\'' if !in_double => {
                    in_single = !in_single;
                    cur.push(ch);
                }
                '"' if !in_single => {
                    in_double = !in_double;
                    cur.push(ch);
                }
                ';' if !in_single && !in_double => {
                    let trimmed = cur.trim();
                    if !trimmed.is_empty() {
                        segments.push(trimmed.to_string());
                    }
                    cur.clear();
                }
                '&' if !in_single && !in_double && chars.peek() == Some(&'&') => {
                    let _ = chars.next();
                    let trimmed = cur.trim();
                    if !trimmed.is_empty() {
                        segments.push(trimmed.to_string());
                    }
                    cur.clear();
                }
                '|' if !in_single && !in_double => {
                    if chars.peek() == Some(&'|') {
                        let _ = chars.next();
                    }
                    let trimmed = cur.trim();
                    if !trimmed.is_empty() {
                        segments.push(trimmed.to_string());
                    }
                    cur.clear();
                }
                _ => cur.push(ch),
            }
        }
        let trimmed = cur.trim();
        if !trimmed.is_empty() {
            segments.push(trimmed.to_string());
        }
    }
    segments
}

fn is_env_assignment_token(tok: &str) -> bool {
    let Some((lhs, _)) = tok.split_once('=') else {
        return false;
    };
    is_valid_env_ident(lhs)
}

fn command_basename_lower(tok: &str) -> String {
    let stripped = tok.trim_matches(|c| c == '\'' || c == '"');
    stripped
        .rsplit('/')
        .next()
        .unwrap_or(stripped)
        .to_ascii_lowercase()
}

fn detect_step_toolchain(script: &str) -> (StepLang, &'static str) {
    let mut lang = StepLang::Unknown;
    let mut distiller: &'static str = "auto";
    let mut distiller_rank: u8 = 0;

    let mut set_distiller = |name: &'static str, rank: u8| {
        if rank > distiller_rank {
            distiller = name;
            distiller_rank = rank;
        }
    };

    for seg in split_shell_commands(script) {
        let tokens: Vec<&str> = seg.split_whitespace().collect();
        let mut idx = 0usize;
        while let Some(&tok) = tokens.get(idx) {
            if is_env_assignment_token(tok) {
                idx += 1;
                continue;
            }
            let base = command_basename_lower(tok);
            if matches!(base.as_str(), "env" | "sudo" | "time" | "command" | "exec") {
                idx += 1;
                while let Some(&flag) = tokens.get(idx) {
                    if flag == "--" {
                        idx += 1;
                        break;
                    }
                    if base == "env" && matches!(flag, "-u" | "--unset" | "-C" | "--chdir") {
                        idx += 1;
                        if idx < tokens.len() {
                            idx += 1;
                        }
                        continue;
                    }
                    if flag.starts_with('-') || (base == "env" && is_env_assignment_token(flag)) {
                        idx += 1;
                        continue;
                    }
                    break;
                }
                continue;
            }
            break;
        }

        let Some(&cmd_tok) = tokens.get(idx) else {
            continue;
        };
        let cmd = command_basename_lower(cmd_tok);
        let next_arg = tokens.get(idx + 1).copied().map(command_basename_lower);
        let next_next_arg = tokens.get(idx + 2).copied().map(command_basename_lower);

        if cmd == "cargo" || cmd == "rustc" {
            lang = StepLang::Rust;
            set_distiller("cargo", 5);
        } else if cmd == "tsc"
            || (matches!(cmd.as_str(), "npx" | "bunx" | "pnpm" | "yarn")
                && next_arg.as_deref() == Some("tsc"))
        {
            lang = StepLang::TypeScript;
            set_distiller("tsc", 4);
        } else if matches!(cmd.as_str(), "vitest" | "jest")
            || (matches!(cmd.as_str(), "npx" | "bunx" | "pnpm" | "yarn")
                && matches!(next_arg.as_deref(), Some("vitest" | "jest")))
        {
            if lang == StepLang::Unknown {
                lang = StepLang::JavaScript;
            }
            set_distiller("jest", 3);
        } else if matches!(
            cmd.as_str(),
            "npm" | "npx" | "bun" | "bunx" | "pnpm" | "yarn"
        ) {
            if lang == StepLang::Unknown {
                lang = StepLang::JavaScript;
            }
        } else if cmd == "pytest"
            || (matches!(cmd.as_str(), "python" | "python3")
                && next_arg.as_deref() == Some("-m")
                && next_next_arg.as_deref() == Some("pytest"))
        {
            if lang == StepLang::Unknown {
                lang = StepLang::Python;
            }
            set_distiller("pytest", 2);
        } else if cmd == "go" && matches!(next_arg.as_deref(), Some("test" | "build" | "vet")) {
            if lang == StepLang::Unknown {
                lang = StepLang::Go;
            }
            set_distiller("go", 1);
        } else if cmd == "mvn" || cmd == "mvnw" {
            if lang == StepLang::Unknown {
                lang = StepLang::JavaMaven;
            }
            set_distiller("junit", 2);
        } else if cmd == "gradle" || cmd == "gradlew" {
            if lang == StepLang::Unknown {
                lang = StepLang::JavaGradle;
            }
            set_distiller("junit", 2);
        } else if cmd == "javac" {
            if lang == StepLang::Unknown {
                lang = StepLang::JavaMaven;
            }
            set_distiller("junit", 1);
        }
    }

    (lang, distiller)
}

fn contains_matrix_expr(input: &str) -> bool {
    let mut rest = input;
    while let Some((_, after_open)) = rest.split_once("${{") {
        if let Some((expr, after_close)) = after_open.split_once("}}") {
            if parse_matrix_key(expr).is_some() {
                return true;
            }
            rest = after_close;
        } else {
            break;
        }
    }
    false
}

fn expand_strategy_matrix(job_val: &Value) -> (bool, Vec<BTreeMap<String, String>>, bool) {
    let Some(matrix_obj) = job_val
        .get("strategy")
        .and_then(|s| s.get("matrix"))
        .and_then(|m| m.as_object())
    else {
        return (false, vec![BTreeMap::new()], false);
    };

    let mut axis_keys: Vec<&String> = matrix_obj
        .keys()
        .filter(|k| k.as_str() != "include" && k.as_str() != "exclude")
        .collect();
    axis_keys.sort();

    let mut rows: Vec<BTreeMap<String, String>> = vec![BTreeMap::new()];
    let mut has_axes = false;
    let mut truncated = false;
    for key in &axis_keys {
        let Some(arr) = matrix_obj.get(key.as_str()).and_then(|v| v.as_array()) else {
            continue;
        };
        let vals: Vec<String> = arr.iter().filter_map(scalar_to_string).collect();
        if vals.is_empty() {
            continue;
        }
        has_axes = true;
        let mut next_rows = Vec::new();
        for existing in &rows {
            for val in &vals {
                if next_rows.len() >= MAX_MATRIX_COMBINATIONS {
                    truncated = true;
                    break;
                }
                let mut cloned = existing.clone();
                cloned.insert((*key).clone(), val.clone());
                next_rows.push(cloned);
            }
            if next_rows.len() >= MAX_MATRIX_COMBINATIONS {
                if next_rows.len() < rows.len().saturating_mul(vals.len()) {
                    truncated = true;
                }
                break;
            }
        }
        rows = next_rows;
    }

    if !has_axes {
        rows.clear();
    }

    if let Some(excludes) = matrix_obj.get("exclude").and_then(|e| e.as_array()) {
        rows.retain(|row| {
            !excludes.iter().any(|ex| {
                ex.as_object().is_some_and(|obj| {
                    !obj.is_empty()
                        && obj.iter().all(|(k, v)| {
                            scalar_to_string(v).is_some_and(|s| row.get(k) == Some(&s))
                        })
                })
            })
        });
    }

    if let Some(includes) = matrix_obj.get("include").and_then(|i| i.as_array()) {
        for inc in includes {
            let Some(inc_obj) = inc.as_object() else {
                continue;
            };
            let inc_map: BTreeMap<String, String> = inc_obj
                .iter()
                .filter_map(|(k, v)| scalar_to_string(v).map(|s| (k.clone(), s)))
                .collect();
            if inc_map.is_empty() {
                continue;
            }
            let mut matched_existing = false;
            let has_shared_axis = inc_map
                .keys()
                .any(|k| axis_keys.iter().any(|ak| ak.as_str() == k.as_str()));
            if !rows.is_empty() && (has_shared_axis || has_axes) {
                for row in &mut rows {
                    let matches_all_shared = inc_map
                        .iter()
                        .filter(|(k, _)| axis_keys.iter().any(|ak| ak.as_str() == k.as_str()))
                        .all(|(k, v)| row.get(k) == Some(v));
                    if matches_all_shared {
                        for (k, v) in &inc_map {
                            row.insert(k.clone(), v.clone());
                        }
                        matched_existing = true;
                    }
                }
            }
            if !matched_existing {
                if rows.len() < MAX_MATRIX_COMBINATIONS {
                    rows.push(inc_map);
                } else {
                    truncated = true;
                }
            }
        }
    }

    if rows.is_empty() {
        rows.push(BTreeMap::new());
    }
    (true, rows, truncated)
}

fn parse_matrix_key(expr: &str) -> Option<&str> {
    let trimmed = expr.trim();
    if let Some(rest) = trimmed.strip_prefix("matrix.") {
        return Some(rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("matrix[")
        && let Some(inner) = rest.strip_suffix(']')
    {
        let key = inner.trim().trim_matches('\'').trim_matches('"').trim();
        if !key.is_empty() {
            return Some(key);
        }
    }
    None
}

fn substitute_matrix_exprs(
    input: &str,
    row: &BTreeMap<String, String>,
    has_matrix: bool,
    shell_context: bool,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some((before, after_open)) = rest.split_once("${{") {
        out.push_str(before);
        if let Some((expr, after_close)) = after_open.split_once("}}") {
            if let Some(key) = parse_matrix_key(expr) {
                if has_matrix {
                    if let Some(val) = row.get(key) {
                        out.push_str(val);
                    }
                } else if shell_context {
                    let ident = sanitize_env_ident(key);
                    out.push_str(&format!("${{MATRIX_{ident}:-}}"));
                }
            } else {
                out.push_str("${{");
                out.push_str(expr);
                out.push_str("}}");
            }
            rest = after_close;
        } else {
            out.push_str("${{");
            rest = after_open;
        }
    }
    out.push_str(rest);
    out
}

fn sanitize_env_ident(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            s.push(ch.to_ascii_uppercase());
        } else {
            s.push('_');
        }
    }
    if s.is_empty() { "KEY".into() } else { s }
}

fn is_valid_env_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_allowlisted_expr_inner(expr: &str) -> Option<(&'static str, String)> {
    for (kind, prefix) in [("secrets", "secrets."), ("vars", "vars."), ("env", "env.")] {
        if let Some(name) = expr.strip_prefix(prefix) {
            let ident = name.trim();
            if is_valid_env_ident(ident) {
                return Some((kind, ident.to_string()));
            }
        }
    }
    None
}

fn collect_unsupported_gha_exprs(input: &str, out: &mut Vec<String>) {
    let mut rest = input;
    while let Some((_, after_open)) = rest.split_once("${{") {
        let Some((raw_expr, after_close)) = after_open.split_once("}}") else {
            break;
        };
        let expr = raw_expr.trim();
        if !expr.is_empty()
            && parse_allowlisted_expr_inner(expr).is_none()
            && parse_matrix_key(expr).is_none()
        {
            push_unique(out, expr.to_string());
        }
        rest = after_close;
    }
}

fn push_allowlist_env_key(
    step_id: &str,
    ident: &str,
    allowlist: &mut Vec<String>,
    warned_stripped: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) {
    if is_runner_stripped_env_key(ident) {
        if warned_stripped.insert(ident.to_string()) {
            warnings.push(format!(
                "step '{step_id}' references env '{ident}' which Sumex runners strip or protect; omitted from env_allowlist — review before running"
            ));
        }
        return;
    }
    push_unique(allowlist, ident.to_string());
}

fn rewrite_inline_gha_exprs(
    step_id: &str,
    script: &str,
    allowlist: &mut Vec<String>,
    warned_stripped: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) -> String {
    let mut out = String::with_capacity(script.len());
    let mut rest = script;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while let Some(ch) = rest.chars().next() {
        let ch_len = ch.len_utf8();
        if escaped {
            out.push(ch);
            escaped = false;
            rest = rest.get(ch_len..).unwrap_or("");
            continue;
        }
        if rest.starts_with("${{") {
            let after_open = rest.get(3..).unwrap_or("");
            if let Some((raw_expr, after_close)) = after_open.split_once("}}") {
                let expr = raw_expr.trim();
                if let Some((kind, ident)) = parse_allowlisted_expr_inner(expr) {
                    if kind != "env" {
                        push_allowlist_env_key(
                            step_id,
                            &ident,
                            allowlist,
                            warned_stripped,
                            warnings,
                        );
                    }
                    out.push_str(&format!("${{{ident}:-}}"));
                } else {
                    let consumed_len = rest.len().saturating_sub(after_close.len());
                    let raw_tok = rest.get(..consumed_len).unwrap_or("");
                    if in_single {
                        out.push_str(raw_tok);
                    } else if in_double {
                        out.push('\\');
                        out.push_str(raw_tok);
                    } else {
                        out.push_str(&shell_single_quote(raw_tok));
                    }
                }
                rest = after_close;
                continue;
            }
            if in_single {
                out.push_str("${{");
            } else if in_double {
                out.push_str("\\${{");
            } else {
                out.push_str("'${{'");
            }
            rest = after_open;
            continue;
        }
        match ch {
            '\\' if !in_single => {
                escaped = true;
                out.push(ch);
            }
            '\'' if !in_double => {
                in_single = !in_single;
                out.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                out.push(ch);
            }
            _ => out.push(ch),
        }
        rest = rest.get(ch_len..).unwrap_or("");
    }
    out
}

fn shell_single_quote(val: &str) -> String {
    format!("'{}'", val.replace('\'', "'\\''"))
}

fn shell_double_quote_escape(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len());
    for ch in literal.chars() {
        if matches!(ch, '\\' | '"' | '$' | '`') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

enum EnvChunk<'a> {
    Literal(&'a str),
    VarRef { kind: &'static str, ident: String },
}

fn parse_matrix_placeholder_prefix(s: &str) -> Option<(String, &str)> {
    let rest = s.strip_prefix("${")?;
    let (ident, after) = rest.split_once(":-}")?;
    if ident.starts_with("MATRIX_") && is_valid_env_ident(ident) {
        Some((ident.to_string(), after))
    } else {
        None
    }
}

fn parse_env_chunks(raw_val: &str) -> Vec<EnvChunk<'_>> {
    let mut chunks = Vec::new();
    let mut rest = raw_val;
    while !rest.is_empty() {
        let next_gha = rest.find("${{");
        let next_mat = rest.find("${MATRIX_");
        let (pos, is_gha) = match (next_gha, next_mat) {
            (Some(a), Some(b)) if a <= b => (a, true),
            (Some(_), Some(b)) => (b, false),
            (Some(a), None) => (a, true),
            (None, Some(b)) => (b, false),
            (None, None) => {
                chunks.push(EnvChunk::Literal(rest));
                break;
            }
        };
        if pos > 0
            && let Some(prefix) = rest.get(..pos)
        {
            chunks.push(EnvChunk::Literal(prefix));
        }
        let Some(tail) = rest.get(pos..) else {
            break;
        };
        if is_gha {
            if let Some(after_open) = tail.strip_prefix("${{")
                && let Some((raw_expr, after_close)) = after_open.split_once("}}")
            {
                if let Some((kind, ident)) = parse_allowlisted_expr_inner(raw_expr.trim()) {
                    chunks.push(EnvChunk::VarRef { kind, ident });
                } else {
                    let consumed_len = tail.len().saturating_sub(after_close.len());
                    if let Some(verbatim) = tail.get(..consumed_len) {
                        chunks.push(EnvChunk::Literal(verbatim));
                    }
                }
                rest = after_close;
            } else {
                chunks.push(EnvChunk::Literal(tail));
                break;
            }
        } else if let Some((ident, after_close)) = parse_matrix_placeholder_prefix(tail) {
            chunks.push(EnvChunk::VarRef {
                kind: "matrix",
                ident,
            });
            rest = after_close;
        } else {
            if let Some(prefix) = tail.get(..2) {
                chunks.push(EnvChunk::Literal(prefix));
            }
            rest = tail.get(2..).unwrap_or("");
        }
    }
    chunks
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.iter().any(|x| x == &item) {
        list.push(item);
    }
}

fn render_env_value_for_shell(
    step_id: &str,
    key: &str,
    raw_val: &str,
    allowlist: &mut Vec<String>,
    warned_stripped: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) -> Option<(String, Vec<String>)> {
    let chunks = parse_env_chunks(raw_val);
    let has_var_ref = chunks.iter().any(|c| matches!(c, EnvChunk::VarRef { .. }));
    if !has_var_ref {
        return Some((shell_single_quote(raw_val), Vec::new()));
    }

    let is_single_self_ref = chunks.len() == 1
        && matches!(
            chunks.first(),
            Some(EnvChunk::VarRef { ident, .. }) if ident == key
        );

    let mut env_deps = Vec::new();
    let mut rhs = String::from("\"");
    for chunk in chunks {
        match chunk {
            EnvChunk::Literal(lit) => rhs.push_str(&shell_double_quote_escape(lit)),
            EnvChunk::VarRef { kind, ident } => {
                if kind == "env" {
                    push_unique(&mut env_deps, ident.clone());
                } else {
                    push_allowlist_env_key(step_id, &ident, allowlist, warned_stripped, warnings);
                }
                rhs.push_str(&format!("${{{ident}:-}}"));
            }
        }
    }
    rhs.push('"');

    if is_single_self_ref {
        None
    } else {
        Some((rhs, env_deps))
    }
}

fn order_env_exports_topologically(
    step_id: &str,
    bindings: BTreeMap<String, (String, Vec<String>)>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let valid_keys: HashSet<String> = bindings.keys().cloned().collect();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: HashMap<String, Vec<String>> = HashMap::new();

    for (k, (_, deps)) in &bindings {
        let mut unique_deps = HashSet::new();
        for dep in deps {
            if dep != k && valid_keys.contains(dep) && unique_deps.insert(dep.clone()) {
                dependents.entry(dep.clone()).or_default().push(k.clone());
            }
        }
        in_degree.insert(k.clone(), unique_deps.len());
    }

    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut ordered_keys: Vec<String> = Vec::with_capacity(bindings.len());

    while let Some(next) = ready.pop_first() {
        ordered_keys.push(next.clone());
        if let Some(children) = dependents.get(&next) {
            for child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child.clone());
                    }
                }
            }
        }
    }

    if ordered_keys.len() < bindings.len() {
        let remaining: Vec<String> = bindings
            .keys()
            .filter(|k| !ordered_keys.iter().any(|ok| ok == *k))
            .cloned()
            .collect();
        warnings.push(format!(
            "step '{step_id}' has cyclic env reference(s): {}",
            remaining.join(", ")
        ));
        ordered_keys.extend(remaining);
    }

    ordered_keys
        .into_iter()
        .filter_map(|k| bindings.get(&k).map(|(rhs, _)| format!("export {k}={rhs}")))
        .collect()
}

fn is_posix_single_word_shell(shell: Option<&str>) -> bool {
    let Some(sh) = shell else {
        return true;
    };
    let mut parts = sh.split_whitespace();
    let Some(first) = parts.next() else {
        return true;
    };
    if parts.next().is_some() {
        return false;
    }
    matches!(
        command_basename_lower(first).as_str(),
        "sh" | "dash" | "ash" | "bash"
    )
}

fn try_parse_zero_shell_commands(
    run_cmd: &str,
    shell: Option<&str>,
    has_dynamic_env: bool,
) -> Option<Vec<Vec<String>>> {
    if has_dynamic_env
        || !is_posix_single_word_shell(shell)
        || run_cmd.contains('\0')
        || run_cmd.contains("${{")
        || run_cmd.contains("${MATRIX_")
    {
        return None;
    }

    let mut commands = Vec::new();
    for raw_line in run_cmd.lines() {
        let stripped = strip_shell_comment(raw_line.trim_end_matches('\r')).trim();
        if stripped.is_empty() {
            continue;
        }
        let mut argv: Vec<String> = Vec::new();
        let mut cur_tok = String::new();
        let mut has_tok = false;
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut chars = stripped.chars().peekable();

        while let Some(ch) = chars.next() {
            if escaped {
                cur_tok.push(ch);
                escaped = false;
                continue;
            }
            if in_single {
                if ch == '\'' {
                    in_single = false;
                } else {
                    cur_tok.push(ch);
                }
                continue;
            }
            if in_double {
                match ch {
                    '"' => in_double = false,
                    '\\' => escaped = true,
                    '$' | '`' => return None,
                    _ => cur_tok.push(ch),
                }
                continue;
            }
            match ch {
                '\'' => {
                    in_single = true;
                    has_tok = true;
                }
                '"' => {
                    in_double = true;
                    has_tok = true;
                }
                '\\' => {
                    escaped = true;
                    has_tok = true;
                }
                c if c.is_ascii_whitespace() => {
                    if has_tok {
                        argv.push(std::mem::take(&mut cur_tok));
                        has_tok = false;
                    }
                }
                '&' => {
                    if chars.peek() != Some(&'&') {
                        return None;
                    }
                    let _ = chars.next();
                    if has_tok {
                        argv.push(std::mem::take(&mut cur_tok));
                        has_tok = false;
                    }
                    let prog = argv.first()?;
                    if is_env_assignment_token(prog)
                        || SHELL_KEYWORDS_AND_BUILTINS.contains(&prog.as_str())
                    {
                        return None;
                    }
                    commands.push(std::mem::take(&mut argv));
                }
                '|' | ';' | '<' | '>' | '(' | ')' | '{' | '}' | '$' | '`' | '*' | '?' | '['
                | ']' => return None,
                '~' if !has_tok => return None,
                _ => {
                    has_tok = true;
                    cur_tok.push(ch);
                }
            }
        }
        if in_single || in_double || escaped {
            return None;
        }
        if has_tok {
            argv.push(cur_tok);
        }
        let prog = argv.first()?;
        if is_env_assignment_token(prog) || SHELL_KEYWORDS_AND_BUILTINS.contains(&prog.as_str()) {
            return None;
        }
        commands.push(argv);
    }

    (!commands.is_empty()).then_some(commands)
}

fn maybe_inject_jest_max_workers(argv: &mut Vec<String>, vcpus: u32) {
    if !crate::validate::is_jest_command_argv(argv)
        || crate::validate::has_jest_worker_bound_argv(argv)
    {
        return;
    }
    let flag = format!("--maxWorkers={}", vcpus.max(1));
    let jest_idx = argv
        .iter()
        .position(|tok| crate::validate::is_jest_prog_basename(tok));
    let insert_at = jest_idx
        .and_then(|j| {
            argv.get(j + 1..)
                .and_then(|tail| tail.iter().position(|tok| tok == "--"))
                .map(|rel| j + 1 + rel)
        })
        .unwrap_or(argv.len());
    argv.insert(insert_at, flag);
}

fn build_step_commands_and_env(
    step_id: &str,
    run_cmd: &str,
    shell: Option<&str>,
    env: &BTreeMap<String, String>,
    is_rust: bool,
    vcpus: u32,
    warnings: &mut Vec<String>,
) -> (Vec<Vec<String>>, BTreeMap<String, String>, Vec<String>) {
    let mut allowlist = Vec::new();
    let mut warned_stripped = HashSet::new();
    if is_rust {
        allowlist.push("CARGO_TARGET_DIR".to_string());
    }

    let has_dynamic_env = env.iter().any(|(k, v)| {
        is_valid_env_ident(k)
            && parse_env_chunks(v)
                .iter()
                .any(|c| matches!(c, EnvChunk::VarRef { .. }))
    });

    if !has_dynamic_env {
        let mut static_env = BTreeMap::new();
        for (k, v) in env {
            if !is_valid_env_ident(k) {
                continue;
            }
            if is_runner_stripped_env_key(k) {
                warnings.push(format!(
                    "step '{step_id}' sets env '{k}' which Sumex runners strip or protect; review before running"
                ));
            }
            static_env.insert(k.clone(), v.clone());
        }
        if let Some(mut direct_cmds) = try_parse_zero_shell_commands(run_cmd, shell, false) {
            for argv in &mut direct_cmds {
                maybe_inject_jest_max_workers(argv, vcpus);
            }
            return (direct_cmds, static_env, allowlist);
        }
        let rewritten_script = rewrite_inline_gha_exprs(
            step_id,
            run_cmd,
            &mut allowlist,
            &mut warned_stripped,
            warnings,
        );
        let cmd = wrap_in_shell(step_id, shell, rewritten_script, warnings);
        return (vec![cmd], static_env, allowlist);
    }

    let mut bindings: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for (k, v) in env {
        if !is_valid_env_ident(k) {
            continue;
        }
        if let Some(rendered) = render_env_value_for_shell(
            step_id,
            k,
            v,
            &mut allowlist,
            &mut warned_stripped,
            warnings,
        ) {
            bindings.insert(k.clone(), rendered);
        }
    }
    let mut script_lines = order_env_exports_topologically(step_id, bindings, warnings);
    script_lines.push(rewrite_inline_gha_exprs(
        step_id,
        run_cmd,
        &mut allowlist,
        &mut warned_stripped,
        warnings,
    ));
    let cmd = wrap_in_shell(step_id, shell, script_lines.join("\n"), warnings);
    (vec![cmd], BTreeMap::new(), allowlist)
}

fn wrap_in_shell(
    step_id: &str,
    shell: Option<&str>,
    final_script: String,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut use_bash = true;
    if let Some(sh) = shell {
        let first = sh.split_whitespace().next().unwrap_or("");
        let base = command_basename_lower(first);
        if base.is_empty() || base == "bash" {
            use_bash = true;
        } else if matches!(base.as_str(), "sh" | "dash" | "ash") {
            use_bash = false;
        } else {
            use_bash = false;
            warnings.push(format!(
                "step '{step_id}' uses non-POSIX shell '{sh}' — wrapped in sh -ec; review and migrate manually"
            ));
        }
    }

    if use_bash {
        vec![
            "bash".to_string(),
            "-eo".to_string(),
            "pipefail".to_string(),
            "-c".to_string(),
            final_script,
        ]
    } else {
        vec!["sh".to_string(), "-ec".to_string(), final_script]
    }
}

fn slugify(raw: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in raw.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    slug.trim_matches('-').to_string()
}

fn make_step_id(job_id: &str, name: Option<&str>, idx: usize) -> String {
    let job_slug = slugify(job_id);
    let name_slug = name.map(slugify).unwrap_or_default();
    let raw = match (job_slug.is_empty(), name_slug.is_empty()) {
        (false, false) => format!("{job_slug}-{name_slug}"),
        (false, true) => format!("{job_slug}-step-{idx}"),
        (true, false) => name_slug,
        (true, true) => format!("step-{idx}"),
    };
    if raw.len() > MAX_STEP_NAME_PREFIX_LEN {
        let cut = raw.floor_char_boundary(MAX_STEP_NAME_PREFIX_LEN);
        raw.get(..cut)
            .unwrap_or(&raw)
            .trim_end_matches('-')
            .to_string()
    } else {
        raw
    }
}

fn clamp_step_id_with_hash(raw: &str, max_len: usize) -> String {
    let trimmed = raw.trim_matches(['-', '.']);
    if trimmed.is_empty() {
        return "step".to_string();
    }
    if trimmed.len() <= max_len {
        return trimmed.to_string();
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    let hex_digest = hex::encode(digest);
    let hash8 = hex_digest.get(..8).unwrap_or(&hex_digest);
    let suffix = format!("-{hash8}");
    if max_len <= suffix.len() {
        return hash8.get(..max_len).unwrap_or(hash8).to_string();
    }
    let prefix_cap = max_len.saturating_sub(suffix.len());
    let cut = trimmed.floor_char_boundary(prefix_cap);
    let prefix = trimmed
        .get(..cut)
        .unwrap_or(trimmed)
        .trim_end_matches(['-', '.']);
    if prefix.is_empty() {
        format!("step{suffix}")
    } else {
        format!("{prefix}{suffix}")
    }
}

fn allocate_unique_step_id(base: &str, used_ids: &mut HashSet<String>) -> String {
    let max_len = sumex_core::dag::MAX_STEP_ID_LEN;
    let clamped_base = clamp_step_id_with_hash(base, max_len);
    if used_ids.insert(clamped_base.clone()) {
        return clamped_base;
    }
    let mut n = 2usize;
    loop {
        let suffix = format!("-{n}");
        let max_prefix = max_len.saturating_sub(suffix.len());
        let prefix = clamp_step_id_with_hash(base, max_prefix);
        let candidate = if prefix.is_empty() {
            format!("step-{n}")
        } else {
            format!("{prefix}{suffix}")
        };
        if used_ids.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_multi_job_github_actions_workflow() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join("ci.yml");
        let out = dir.path().join("pipeline.ts");
        std::fs::write(
            &wf,
            r#"
name: Demo CI
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Check Rust
        run: cargo check --workspace
  test:
    needs: build
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: web
    steps:
      - name: Typecheck
        run: npx tsc --noEmit
"#,
        )
        .unwrap();

        let count = import_github_actions(&wf, &out).unwrap();
        assert_eq!(count, 2);
        let generated = std::fs::read_to_string(&out).unwrap();
        assert!(generated.contains("name: \"Demo CI\""));
        assert!(generated.contains("distiller: \"cargo\""));
        assert!(generated.contains("distiller: \"tsc\""));
        assert!(generated.contains("depends_on: [\"build-check-rust\"]"));
        assert!(generated.contains("workdir: \"web\""));
    }

    #[test]
    fn rejects_workflow_without_run_steps() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join("empty.yml");
        let out = dir.path().join("pipeline.ts");
        std::fs::write(
            &wf,
            "name: Empty\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n",
        )
        .unwrap();
        assert!(import_github_actions(&wf, &out).is_err());
    }

    #[test]
    fn imports_github_actions_cron_schedule() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join("nightly.yml");
        let out = dir.path().join("pipeline.ts");
        std::fs::write(
            &wf,
            r#"
name: Nightly Sweep
on:
  schedule:
    - cron: "15 3 * * *"
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Run Audit
        run: cargo test --workspace
"#,
        )
        .unwrap();

        let count = import_github_actions(&wf, &out).unwrap();
        assert_eq!(count, 1);
        let generated = std::fs::read_to_string(&out).unwrap();
        assert!(generated.contains("schedule: { cron: \"15 3 * * *\" }"));

        // Polyglot go & pytest detection
        let wf_poly = dir.path().join("poly.yml");
        let out_poly = dir.path().join("poly.ts");
        std::fs::write(
            &wf_poly,
            "name: Poly\njobs:\n  api:\n    steps:\n      - name: Go Test\n        run: go test ./...\n  py:\n    steps:\n      - name: Pytest\n        run: pytest -q\n",
        )
        .unwrap();
        assert_eq!(import_github_actions(&wf_poly, &out_poly).unwrap(), 2);
        let poly_ts = std::fs::read_to_string(&out_poly).unwrap();
        assert!(poly_ts.contains("distiller: \"go\""));
        assert!(poly_ts.contains("distiller: \"pytest\""));
    }

    #[test]
    fn fixes_unnamed_step_needs_collisions_non_ascii_and_empty_parent_out() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join("complex.yml");
        std::fs::write(
            &wf,
            r#"
name: Collisions And Unnamed
jobs:
  build_a:
    steps:
      - run: echo first
      - name: Same Name
        run: echo second
      - name: Same Name
        run: echo third
      - name: "Very Long Step Name Exceeding Forty Eight Characters Number One"
        run: echo long1
      - name: "Very Long Step Name Exceeding Forty Eight Characters Number Two"
        run: echo long2
      - name: "🚀"
        run: echo emoji1
      - name: "🔥"
        run: echo emoji2
  build.a:
    steps:
      - run: echo colliding job slug
  after_unnamed:
    needs: [build_a, build.a]
    steps:
      - run: echo after
"#,
        )
        .unwrap();

        let out = dir.path().join("pipeline.ts");
        let count = import_github_actions(&wf, &out).unwrap();
        assert_eq!(count, 9);
        let ts = std::fs::read_to_string(&out).unwrap();

        // Extract every `step("...", {` ID and `depends_on: [...]` to verify DAG invariants
        let mut step_ids = Vec::new();
        for line in ts.lines() {
            if let Some(rest) = line.trim().strip_prefix("step(\"")
                && let Some((id, _)) = rest.split_once('"')
            {
                step_ids.push(id.to_string());
            }
        }
        assert_eq!(step_ids.len(), 9);
        let unique: std::collections::HashSet<&str> = step_ids.iter().map(String::as_str).collect();
        assert_eq!(unique.len(), 9, "duplicate step IDs emitted: {step_ids:?}");

        // Unnamed step in build.a (`build-a-step-1` or deduplicated) must match depends_on in after_unnamed
        let build_dot_a_id = &step_ids[7];
        assert!(
            ts.contains(&format!("\"{build_dot_a_id}\"")) && ts.contains("depends_on:"),
            "expected valid depends_on in:\n{ts}"
        );
        // Specifically verify `after_unnamed` depends on `emoji2` ID (step_ids[6]) and `build_dot_a_id` (step_ids[7])
        let expected_last_a = &step_ids[6];
        let expected_last_b = &step_ids[7];
        assert!(
            ts.contains(&format!(
                "depends_on: [\"{expected_last_a}\",\"{expected_last_b}\"]"
            )),
            "expected depends_on [\"{expected_last_a}\",\"{expected_last_b}\"] in:\n{ts}"
        );

        // Also verify formatting of `depends_on` never self-cycles or uses unknown IDs
        for line in ts.lines() {
            if let Some(rest) = line.trim().strip_prefix("depends_on:") {
                let deps: Vec<String> = serde_json::from_str(rest.trim_end_matches(',')).unwrap();
                for d in deps {
                    assert!(unique.contains(d.as_str()), "unknown dep {d} in:\n{ts}");
                }
            }
        }
    }

    #[test]
    fn generates_fail_fast_shells_and_preserves_transitive_needs_defaults_env_matrix_and_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join("full.yml");
        let out = dir.path().join("pipeline.ts");
        std::fs::write(
            &wf,
            r#"
name: Full GHA
defaults:
  run:
    working-directory: workspace
    shell: bash
env:
  GLOBAL_FLAG: "yes"
  SHARED_VAR: "from-wf"
jobs:
  prep:
    env:
      SHARED_VAR: "from-job"
    steps:
      - name: Fail-fast test
        run: |
          echo "GLOBAL=$GLOBAL_FLAG SHARED=$SHARED_VAR"
          cargo check --workspace
  reusable_gate:
    needs: prep
    uses: org/repo/.github/workflows/gate.yml@main
  uses_only_steps:
    needs: reusable_gate
    steps:
      - uses: actions/checkout@v4
  matrix_test:
    needs: uses_only_steps
    defaults:
      run:
        shell: sh
    strategy:
      matrix:
        pkg: [core, cli]
        include:
          - pkg: cli
            extra_flag: "--all-targets"
    steps:
      - name: Test ${{ matrix.pkg }}
        working-directory: crates/${{ matrix.pkg }}
        run: |
          npx tsc --noEmit ${{ matrix.extra_flag }}
          echo done ${{ matrix.missing_or_unset }}
  deploy:
    needs: matrix_test
    steps:
      - name: Multi-line fail
        run: |
          false
          exit 0
      - name: Pipe shell fallback
        shell: sh
        run: echo ok | cat
"#,
        )
        .unwrap();

        let count = import_github_actions(&wf, &out).unwrap();
        assert_eq!(count, 5);
        let ts = std::fs::read_to_string(&out).unwrap();

        // Fail-fast shell commands (`bash -eo pipefail -c` from workflow defaults, `sh -ec` from shell override)
        assert!(
            ts.contains("[\"bash\",\"-eo\",\"pipefail\",\"-c\""),
            "expected bash -eo pipefail -c in:\n{ts}"
        );
        assert!(ts.contains("[\"sh\",\"-ec\""), "expected sh -ec in:\n{ts}");

        // Transitive `needs:` across reusable `uses:`-only jobs (`prep` -> `reusable_gate` -> `uses_only_steps` -> `matrix_test`)
        assert!(
            ts.contains("depends_on: [\"prep-fail-fast-test\"]"),
            "expected transitive depends_on across uses-only jobs in:\n{ts}"
        );

        // Workflow defaults (`workdir: "workspace"`) and declarative static `env` propagation
        assert!(ts.contains("workdir: \"workspace\""));
        assert!(
            ts.contains("env: {\"GLOBAL_FLAG\":\"yes\",\"SHARED_VAR\":\"from-job\"}"),
            "expected declarative static env in:\n{ts}"
        );
        assert!(
            ts.contains(
                "commands: [[\"npx\",\"tsc\",\"--noEmit\",\"--all-targets\"],[\"echo\",\"done\""
            ),
            "expected zero-shell commands for matrix_test in:\n{ts}"
        );

        // Matrix expansion and clean removal of `${{ matrix.* }}`
        assert!(
            !ts.contains("${{ matrix."),
            "unexpanded matrix expression in:\n{ts}"
        );
        assert!(ts.contains("workdir: \"crates/core\""));
        assert!(ts.contains("workdir: \"crates/cli\""));
        assert!(ts.contains("--all-targets"));
        // Deploy waits for BOTH matrix branches
        assert!(
            ts.contains("depends_on: [\"matrix-test-test-core\",\"matrix-test-test-cli\"]")
                || ts.contains("depends_on: [\"matrix-test-test-core\", \"matrix-test-test-cli\"]"),
            "expected deploy to depend on both matrix branches in:\n{ts}"
        );

        // Inferred inputs include `**/Cargo.toml` for Rust and `tsconfig.json` for TypeScript
        assert!(ts.contains("**/Cargo.toml"));
        assert!(ts.contains("tsconfig.json"));

        // Verify generated fail-fast shell commands actually fail on `false\nexit 0`
        let sh_fail = std::process::Command::new("sh")
            .args(["-ec", "false\nexit 0"])
            .status()
            .unwrap();
        assert!(!sh_fail.success());

        let bash_pipefail = std::process::Command::new("bash")
            .args(["-eo", "pipefail", "-c", "false | cat\nexit 0"])
            .status()
            .unwrap();
        assert!(!bash_pipefail.success());
    }

    #[test]
    fn handles_matrix_exclude_missing_matrix_secrets_env_and_needs_cycles() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join("edge.yml");
        let out = dir.path().join("edge.ts");
        std::fs::write(
            &wf,
            r#"
name: Edge Cases
jobs:
  cycle_a:
    needs: cycle_b
    uses: org/repo/.github/workflows/a.yml@main
  cycle_b:
    needs: cycle_a
    uses: org/repo/.github/workflows/b.yml@main
  matrix_ex:
    strategy:
      matrix:
        os: [ubuntu, macos]
        mode: [debug, release]
        exclude:
          - os: macos
            mode: debug
    steps:
      - run: echo "${{ matrix.os }}-${{ matrix.mode }}"
  no_matrix_expr:
    needs: cycle_a
    env:
      MY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
      STATIC_VAL: "ok"
    steps:
      - working-directory: ${{ matrix.missing }}
        run: echo "t=${{ matrix.target }}"
"#,
        )
        .unwrap();

        let count = import_github_actions(&wf, &out).unwrap();
        // 4 - 1 excluded = 3 matrix rows + 1 no_matrix_expr = 4 steps
        assert_eq!(count, 4);
        let ts = std::fs::read_to_string(&out).unwrap();
        assert!(!ts.contains("macos-debug"));
        assert!(ts.contains("ubuntu-debug"));
        assert!(ts.contains("ubuntu-release"));
        assert!(ts.contains("macos-release"));
        assert!(!ts.contains("${{ matrix."));
        assert!(ts.contains("${MATRIX_TARGET:-}"));
        assert!(ts.contains("\"DEPLOY_TOKEN\""));
        assert!(ts.contains("STATIC_VAL='ok'"));
        assert!(!ts.contains("workdir:"));
    }

    #[test]
    fn issue_168_rewrites_inline_gha_exprs_orders_env_and_merges_disjoint_matrix_include() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join("issue168.yml");
        let out = dir.path().join("pipeline.ts");
        std::fs::write(
            &wf,
            r#"
name: Issue 168 GHA
env:
  API_URL: ${{ env.BASE_URL }}
  BASE_URL: https://example.com
  DERIVED_TOK: ${{ env.RAW_TOK }}
  RAW_TOK: ${{ secrets.APP_TOK }}
jobs:
  inline_and_env:
    steps:
      - name: Inline Refs
        run: |
          echo "sec=${{ secrets.API_KEY }} var=${{ vars.DEPLOY_ENV }} ev=${{ env.API_URL }} sha=${{ github.sha }}"
  matrix_disjoint:
    strategy:
      matrix:
        os: [ubuntu, macos]
        include:
          - rust: stable
    steps:
      - run: echo "${{ matrix.os }}-${{ matrix.rust }}"
  matrix_include_only:
    strategy:
      matrix:
        include:
          - target: x86_64
          - target: aarch64
    steps:
      - run: echo "${{ matrix.target }}"
"#,
        )
        .unwrap();

        let count = import_github_actions(&wf, &out).unwrap();
        // 1 (inline_and_env) + 2 (matrix_disjoint: ubuntu+stable, macos+stable) + 2 (matrix_include_only) = 5
        assert_eq!(count, 5);
        let ts = std::fs::read_to_string(&out).unwrap();

        // 1. Inline secrets/vars/env rewritten to ${FOO:-}; allowlist includes secrets+vars; github.sha preserved.
        assert!(
            !ts.contains("${{ secrets."),
            "unrewritten secrets expr in:\n{ts}"
        );
        assert!(!ts.contains("${{ vars."), "unrewritten vars expr in:\n{ts}");
        assert!(!ts.contains("${{ env."), "unrewritten env expr in:\n{ts}");
        assert!(ts.contains("${API_KEY:-}"));
        assert!(ts.contains("${DEPLOY_ENV:-}"));
        assert!(ts.contains("${API_URL:-}"));
        assert!(ts.contains("${{ github.sha }}"));
        assert!(ts.contains("\"API_KEY\""));
        assert!(ts.contains("\"DEPLOY_ENV\""));
        assert!(ts.contains("\"APP_TOK\""));

        // 2. Literal and secret env bindings emitted BEFORE `${{ env.* }}`-derived bindings.
        let pos_base = ts.find("export BASE_URL='https://example.com'").unwrap();
        let pos_api = ts.find("export API_URL=\\\"${BASE_URL:-}\\\"").unwrap();
        assert!(
            pos_base < pos_api,
            "expected BASE_URL before API_URL in:\n{ts}"
        );
        let pos_raw = ts.find("export RAW_TOK=\\\"${APP_TOK:-}\\\"").unwrap();
        let pos_derived = ts.find("export DERIVED_TOK=\\\"${RAW_TOK:-}\\\"").unwrap();
        assert!(
            pos_raw < pos_derived,
            "expected RAW_TOK before DERIVED_TOK in:\n{ts}"
        );

        // 3. Disjoint matrix.include (`rust: stable`) merged into BOTH `ubuntu` and `macos` rows (no orphan row).
        assert!(ts.contains("matrix-disjoint-step-1-ubuntu-stable"));
        assert!(ts.contains("matrix-disjoint-step-1-macos-stable"));
        assert!(!ts.contains("matrix-disjoint-step-1-stable\""));

        // 4. Axis-less matrix.include still yields separate rows (`x86_64`, `aarch64`).
        assert!(ts.contains("matrix-include-only-step-1-x86-64"));
        assert!(ts.contains("matrix-include-only-step-1-aarch64"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_output_and_overwrite_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join("ci.yml");
        let out = dir.path().join("pipeline.ts");
        let real_target = dir.path().join("target.ts");
        let symlink_out = dir.path().join("sym.ts");
        let symlink_dir = dir.path().join("symdir");
        let real_dir = dir.path().join("realdir");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::write(&real_target, "old\n").unwrap();
        std::os::unix::fs::symlink(&real_target, &symlink_out).unwrap();
        std::os::unix::fs::symlink(&real_dir, &symlink_dir).unwrap();
        std::fs::write(
            &wf,
            "name: Guard\njobs:\n  build:\n    steps:\n      - run: echo ok\n",
        )
        .unwrap();

        assert!(import_github_actions(&wf, &symlink_out).is_err());
        assert_eq!(std::fs::read_to_string(&real_target).unwrap(), "old\n");
        assert!(
            import_github_actions_with_options(&wf, &symlink_dir.join("out.ts"), true).is_err()
        );

        assert_eq!(import_github_actions(&wf, &out).unwrap(), 1);
        std::fs::write(&out, "custom\n").unwrap();
        let overwrite_err = import_github_actions(&wf, &out).unwrap_err();
        assert!(overwrite_err.to_string().contains("--force"));
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "custom\n");

        let rep = import_github_actions_with_options(&wf, &out, true).unwrap();
        assert_eq!(rep.step_count, 1);
        assert!(
            std::fs::read_to_string(&out)
                .unwrap()
                .contains("definePipeline(")
        );
    }

    #[test]
    fn issue_207_hardens_shells_env_quoting_chaining_toolchain_timeout_and_warnings() {
        let mut crons = String::new();
        crons.push_str("  schedule:\n    - cron: \"0 1 * * *\"\n    - cron: \"0 2 * * *\"\n");
        let items: Vec<String> = (0..35).map(|i| format!("v{i}")).collect();
        let wf = format!(
            r#"
name: Issue 207 Hardening
on:
{crons}
env:
  A_FINAL: "${{{{ env.B_MID }}}}/done"
  B_MID: "${{{{ env.C_BASE }}}}/mid"
  C_BASE: "https://example.com/$5"
  AUTH_HDR: "Bearer ${{{{ secrets.API_TOKEN }}}}"
jobs:
  reusable_only:
    uses: org/repo/.github/workflows/reuse.yml@main
  poly:
    if: github.event_name == 'push'
    continue-on-error: true
    timeout-minutes: 15
    services:
      postgres:
        image: postgres:16
    steps:
      - uses: actions/checkout@v4
      - name: Non-POSIX Python
        shell: python3
        if: runner.os == 'Linux'
        continue-on-error: true
        timeout-minutes: 5
        run: print("hello")
      - name: Comment cargo not rust
        run: |
          # cargo test should not trigger rust
          echo ubuntu-latest
      - name: Matrix placeholder env
        env:
          FOO: "${{{{ matrix.bar }}}}"
          MATRIX_SELF: "${{{{ matrix.self }}}}"
        run: echo "$FOO"
      - name: Pytest module
        run: python3 -m pytest -q
      - name: Go build
        run: go build ./...
      - name: Excessive timeout
        timeout-minutes: 2000
        run: echo clamp
  matrix_non_matrix_expr:
    strategy:
      matrix:
        os: [ubuntu, macos]
    steps:
      - name: "Build ${{{{ github.ref_name }}}}"
        run: echo "${{{{ matrix.os }}}}"
  big_matrix:
    strategy:
      matrix:
        item: [{}]
    steps:
      - run: echo "${{{{ matrix.item }}}}"
"#,
            items.join(", ")
        );
        let (ts, report) = convert_github_actions_yaml_report(&wf).unwrap();
        let _ = report.step_count;

        // Matrix placeholder without strategy.matrix is double-quoted and allowlisted.
        assert!(
            ts.contains("export FOO=\\\"${MATRIX_BAR:-}\\\""),
            "expected double-quoted MATRIX_BAR in:\n{ts}"
        );
        assert!(
            !ts.contains("export FOO='${MATRIX_BAR:-}'"),
            "must not single-quote MATRIX_BAR in:\n{ts}"
        );
        assert!(ts.contains("\"MATRIX_BAR\""));
        assert!(ts.contains("\"MATRIX_SELF\""));
        assert!(!ts.contains("export MATRIX_SELF="));

        // Partial inline env expressions & literal `$5` escaping.
        assert!(ts.contains("export AUTH_HDR=\\\"Bearer ${API_TOKEN:-}\\\""));
        assert!(ts.contains("export C_BASE='https://example.com/$5'"));
        assert!(ts.contains("export B_MID=\\\"${C_BASE:-}/mid\\\""));
        assert!(ts.contains("export A_FINAL=\\\"${B_MID:-}/done\\\""));

        // Topological order across reverse-alphabetical 3-hop chain.
        let p_c = ts.find("export C_BASE=").unwrap();
        let p_b = ts.find("export B_MID=").unwrap();
        let p_a = ts.find("export A_FINAL=").unwrap();
        assert!(p_c < p_b && p_b < p_a, "wrong env order in:\n{ts}");

        // Word-boundary toolchain detection.
        let comment_block = ts
            .split("poly-comment-cargo-not-rust")
            .nth(1)
            .unwrap()
            .split("}),")
            .next()
            .unwrap();
        assert!(comment_block.contains("distiller: \"auto\""));
        assert!(!comment_block.contains("Cargo.toml"));
        assert!(!comment_block.contains("tsconfig.json"));
        assert!(ts.contains("distiller: \"pytest\""));
        assert!(ts.contains("distiller: \"go\""));

        // timeout-minutes mapped (step 5m overrides job 15m; 2000m clamped to 86_400_000 ms).
        assert!(ts.contains("timeout_ms: 300000"));
        assert!(ts.contains("timeout_ms: 900000"));
        assert!(ts.contains("timeout_ms: 86400000"));

        // Non-matrix expression in step name still appends matrix slug suffix.
        assert!(ts.contains("matrix-non-matrix-expr-build-github-ref-name-ubuntu"));
        assert!(ts.contains("matrix-non-matrix-expr-build-github-ref-name-macos"));

        // Comprehensive warnings emitted.
        let joined = report.warnings.join("\n");
        for expected in [
            "cron schedule",
            "reusable workflow",
            "if:",
            "services:",
            "continue-on-error",
            "uses:",
            "non-POSIX shell 'python3'",
            "truncated",
            "clamped to maximum",
        ] {
            assert!(
                joined.contains(expected),
                "missing warning '{expected}' in:\n{joined}"
            );
        }
    }

    #[test]
    fn warns_on_cyclic_env_references_and_pwsh_cmd_shells() {
        let wf = r#"
name: Cycles And Shells
jobs:
  j1:
    env:
      ENV_A: "${{ env.ENV_B }}"
      ENV_B: "${{ env.ENV_A }}"
    steps:
      - name: Win pwsh
        shell: pwsh
        run: Write-Host hi
      - name: Win cmd
        shell: cmd
        run: echo hi
"#;
        let (_ts, report) = convert_github_actions_yaml_report(wf).unwrap();
        let joined = report.warnings.join("\n");
        assert!(joined.contains("cyclic env reference(s)"), "{joined}");
        assert!(joined.contains("non-POSIX shell 'pwsh'"), "{joined}");
        assert!(joined.contains("non-POSIX shell 'cmd'"), "{joined}");
    }

    #[test]
    fn covers_symlink_containment_timeouts_shell_wrappers_and_env_edge_cases() -> Result<()> {
        let minimal_wf = r#"
name: Minimal
jobs:
  check:
    steps:
      - name: Say ok
        run: echo ok
"#;
        let (minimal_ts, minimal_count) = convert_github_actions_yaml(minimal_wf)?;
        assert_eq!(minimal_count, 1);
        assert!(minimal_ts.contains("definePipeline("), "{minimal_ts}");

        let dir = tempfile::tempdir()?;
        let dir_err = write_output_file(dir.path(), "ignored", true)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(dir_err.contains("is a directory"), "{dir_err}");

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir()?;
            let sub = dir.path().join("sub");
            std::fs::create_dir_all(&sub)?;
            check_relative_symlink_containment_in(dir.path(), Path::new("./sub/pipeline.ts"))?;

            let file_target = dir.path().join("real.ts");
            std::fs::write(&file_target, "// real\n")?;
            std::os::unix::fs::symlink(&file_target, dir.path().join("link.ts"))?;
            let link_err = check_relative_symlink_containment_in(dir.path(), Path::new("link.ts"))
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(
                link_err.contains("refusing symlink at output path"),
                "{link_err}"
            );

            std::os::unix::fs::symlink(outside.path(), dir.path().join("escape"))?;
            let escape_err =
                check_relative_symlink_containment_in(dir.path(), Path::new("escape/pipeline.ts"))
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
            assert!(
                escape_err.contains("refusing symlink escaping"),
                "{escape_err}"
            );

            std::os::unix::fs::symlink(
                dir.path().join("does-not-exist"),
                dir.path().join("broken"),
            )?;
            let broken_err =
                check_relative_symlink_containment_in(dir.path(), Path::new("broken/pipeline.ts"))
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
            assert!(
                broken_err.contains("refusing broken symlink"),
                "{broken_err}"
            );
        }

        let wf = r#"
name: Edge CI
jobs:
  edge:
    strategy:
      matrix:
        ver: ["1.98"]
    env:
      MIXED: "sha=${{ github.sha }} key=${{ secrets.API_KEY }} ver=${MATRIX_VER:-} raw=${MATRIX_ bad=$`\"\\ tail=${{ unclosed"
    steps:
      - name: String timeout
        timeout-minutes: "2.5"
        run: echo ok
      - name: Bad string timeout
        timeout-minutes: "soon"
        run: echo ok
      - name: Zero timeout
        timeout-minutes: 0
        run: echo ok
      - name: Min clamped timeout
        timeout-minutes: 0.001
        run: echo ok
      - name: Bool timeout
        timeout-minutes: true
        run: echo ok
      - name: Wrapped cargo
        run: |
          echo 'it # not comment' && echo "esc\"quoted\\ok" || echo fallback; printf x | cat # trailing comment
          FOO=1 env -u BAR -- sudo time command exec cargo check
      - name: Npx tsc
        run: npx tsc --noEmit
      - name: Pytest check
        run: pytest -q
"#;
        let (ts, report) = convert_github_actions_yaml_report(wf)?;
        let warnings = report.warnings.join("\n");
        assert!(ts.contains("timeout_ms: 150000"), "{ts}");
        assert!(ts.contains("timeout_ms: 600000"), "{ts}");
        assert!(ts.contains("timeout_ms: 1000"), "{ts}");
        assert!(
            warnings.contains("non-numeric timeout-minutes 'soon'"),
            "{warnings}"
        );
        assert!(
            warnings.contains("invalid timeout-minutes '0'"),
            "{warnings}"
        );
        assert!(
            warnings.contains("clamped to minimum 1000 ms"),
            "{warnings}"
        );
        assert!(
            warnings.contains("unsupported timeout-minutes value"),
            "{warnings}"
        );
        assert!(ts.contains("\"Cargo.toml\""), "{ts}");
        assert!(ts.contains("distiller: \"cargo\""), "{ts}");
        assert!(ts.contains("\"tsconfig.json\""), "{ts}");
        assert!(ts.contains("distiller: \"pytest\""), "{ts}");
        assert!(
            ts.contains("env_allowlist: [\"API_KEY\",\"MATRIX_VER\"]"),
            "{ts}"
        );
        assert!(ts.contains("${API_KEY:-}"), "{ts}");
        assert!(ts.contains("${MATRIX_VER:-}"), "{ts}");
        assert!(ts.contains("\\${{ github.sha }}"), "{ts}");
        assert!(ts.contains("\\${{ unclosed"), "{ts}");
        assert!(ts.contains("\\${MATRIX_ bad="), "{ts}");
        Ok(())
    }

    mod proptest_import_gha {
        use super::import_github_actions;
        use proptest::prelude::*;

        fn proptest_cfg() -> ProptestConfig {
            let cases = std::env::var("PROPTEST_CASES")
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|&c| c > 0)
                .unwrap_or(64);
            ProptestConfig {
                cases,
                failure_persistence: None,
                ..ProptestConfig::default()
            }
        }

        proptest! {
            #![proptest_config(proptest_cfg())]

            #[test]
            fn import_gha_never_panics_and_emits_valid_pipeline(
                arbitrary in ".*",
                job_a in "[a-z][a-z0-9_]{1,10}",
                job_b in "[a-z][a-z0-9_]{1,10}",
                msg in "[a-zA-Z0-9_-]{1,16}",
            ) {
                let dir = tempfile::tempdir().expect("tempdir");
                let arb_wf = dir.path().join("arb.yml");
                let arb_out = dir.path().join("arb.ts");
                std::fs::write(&arb_wf, arbitrary.as_bytes()).expect("write arb");
                let _ = import_github_actions(&arb_wf, &arb_out);

                prop_assume!(job_a != job_b);
                let yaml = format!(
                    "name: PropCI\njobs:\n  {job_a}:\n    steps:\n      - run: echo {msg}\n  {job_b}:\n    needs: {job_a}\n    steps:\n      - run: echo ok\n"
                );
                let wf = dir.path().join("valid.yml");
                let out = dir.path().join("pipeline.ts");
                std::fs::write(&wf, yaml).expect("write valid wf");
                let count = import_github_actions(&wf, &out).expect("valid generated gha yaml");
                prop_assert_eq!(count, 2);
                let rendered = std::fs::read_to_string(&out).expect("read rendered ts");
                prop_assert!(rendered.contains("definePipeline("));
                let dag = sumex_dsl::evaluate_pipeline_ts(&rendered)
                    .expect("imported pipeline must evaluate in sumex-dsl");
                let findings = crate::validate::lint_dag_in_repo(&dag, None);
                prop_assert!(
                    !findings
                        .iter()
                        .any(|f| f.severity == crate::validate::ValidateSeverity::Error),
                    "unexpected validate errors: {:?}",
                    findings
                );
                prop_assert!(
                    !findings.iter().any(|f| f.code == "UNBOUNDED_JEST_WORKERS"),
                    "unexpected unbounded jest workers: {:?}",
                    findings
                );
            }
        }
    }

    #[test]
    fn wave_d1_polyglot_toolchain_detection_and_inputs() {
        let cases = [
            ("npx jest --ci", StepLang::JavaScript, "jest"),
            ("vitest run", StepLang::JavaScript, "jest"),
            ("npm test", StepLang::JavaScript, "auto"),
            ("pnpm run build", StepLang::JavaScript, "auto"),
            ("bun test", StepLang::JavaScript, "auto"),
            ("npx tsc --noEmit", StepLang::TypeScript, "tsc"),
            ("pytest -q", StepLang::Python, "pytest"),
            ("python3 -m pytest tests", StepLang::Python, "pytest"),
            ("go test ./...", StepLang::Go, "go"),
            ("go vet ./...", StepLang::Go, "go"),
            ("go build ./...", StepLang::Go, "go"),
            ("mvn -B test", StepLang::JavaMaven, "junit"),
            ("./mvnw verify", StepLang::JavaMaven, "junit"),
            ("gradle test", StepLang::JavaGradle, "junit"),
            ("./gradlew check", StepLang::JavaGradle, "junit"),
            ("javac Main.java", StepLang::JavaMaven, "junit"),
            (
                "vitest run && npx tsc --noEmit",
                StepLang::TypeScript,
                "tsc",
            ),
            ("pytest && cargo test", StepLang::Rust, "cargo"),
        ];
        for (cmd, exp_lang, exp_dist) in cases {
            let (lang, dist) = detect_step_toolchain(cmd);
            assert_eq!((lang, dist), (exp_lang, exp_dist), "for cmd: {cmd}");
        }

        let yaml = r#"
name: Polyglot
jobs:
  checks:
    steps:
      - name: rust
        run: cargo test
      - name: js
        run: npx jest --ci
      - name: ts
        run: npx tsc --noEmit
      - name: py
        run: pytest -q
      - name: go
        run: go test ./...
      - name: mvn
        run: mvn -B test
      - name: gradle
        run: ./gradlew test
"#;
        let (ts, count) = convert_github_actions_yaml(yaml).unwrap();
        assert_eq!(count, 7);
        assert_eq!(
            ts.matches("CARGO_TARGET_DIR").count(),
            1,
            "CARGO_TARGET_DIR must only be allowlisted on the Rust step:\n{ts}"
        );
        assert!(ts.contains("distiller: \"jest\""), "{ts}");
        assert!(ts.contains("distiller: \"junit\""), "{ts}");
        assert!(
            ts.contains("\"**/*.js\", \"**/*.mjs\", \"**/*.cjs\""),
            "{ts}"
        );
        assert!(
            ts.contains("\"**/package.json\", \"tsconfig.json\""),
            "{ts}"
        );
        assert!(ts.contains("\"**/*.py\", \"**/*.pyi\""), "{ts}");
        assert!(ts.contains("\"go.mod\", \"go.sum\", \"**/*.go\""), "{ts}");
        assert!(
            ts.contains("\"pom.xml\", \"**/pom.xml\", \"**/*.java\""),
            "{ts}"
        );
        assert!(
            ts.contains("\"build.gradle\", \"build.gradle.kts\", \"settings.gradle\", \"settings.gradle.kts\", \"**/*.java\", \"**/*.kt\""),
            "{ts}"
        );
    }

    #[test]
    fn issue_422_zero_shell_commands_declarative_env_and_shell_fallbacks() {
        let wf = r#"
name: Zero Shell
env:
  APP_MODE: ci
jobs:
  direct:
    steps:
      - name: Single cmd
        env:
          HELLO_MSG: "world"
          GITHUB_TOKEN: "placeholder"
        run: echo 'hello world' "two words" esc\ space # trailing comment
      - name: Multi line and chain
        shell: /bin/bash
        run: |
          # header comment
          cargo fmt --all -- --check && cargo check --workspace
          echo done
      - name: Empty shell
        shell: ""
        run: echo ok
  fallbacks:
    steps:
      - name: Pipe
        run: echo hi | cat
      - name: Background
        run: echo hi &
      - name: Redirect
        run: echo hi > out.txt
      - name: Subshell
        run: (echo hi)
      - name: Glob
        run: echo *.rs
      - name: Tilde
        run: ls ~/bin
      - name: Var in double quotes
        run: echo "$HOME"
      - name: Backtick in double quotes
        run: echo "`id`"
      - name: Inline env assign
        run: FOO=1 echo hi
      - name: Inline env before chain
        run: FOO=1 echo hi && echo ok
      - name: Builtin
        run: cd src && echo ok
      - name: Builtin at end
        run: echo ok && exit 0
      - name: Comments only
        run: |
          # just a comment
      - name: Unclosed quote
        run: echo "oops
      - name: Trailing escape
        run: echo oops\
      - name: Multiword shell
        shell: bash -l
        run: echo ok
      - name: Non-posix shell
        shell: python3
        run: print("ok")
      - name: Tilde literal mid-token
        run: echo foo~bar
      - name: Double escaped quote
        run: echo "a\"b"
"#;
        let (ts, report) = convert_github_actions_yaml_report(wf).unwrap();
        let dag = sumex_dsl::evaluate_pipeline_ts(&ts).unwrap();
        assert_eq!(report.step_count, dag.steps.len());

        let step_by_id = |suffix: &str| {
            dag.steps
                .iter()
                .find(|s| s.id.ends_with(suffix))
                .unwrap_or_else(|| panic!("missing step ending with {suffix} in:\n{ts}"))
        };

        let single = step_by_id("single-cmd");
        assert_eq!(
            single.effective_commands(),
            vec![vec!["echo", "hello world", "two words", "esc space"]]
        );
        assert_eq!(single.env.get("APP_MODE").map(String::as_str), Some("ci"));
        assert_eq!(
            single.env.get("HELLO_MSG").map(String::as_str),
            Some("world")
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("GITHUB_TOKEN") && w.contains("strip or protect")),
            "{:?}",
            report.warnings
        );

        let multi = step_by_id("multi-line-and-chain");
        assert_eq!(
            multi.effective_commands(),
            vec![
                vec!["cargo", "fmt", "--all", "--", "--check"],
                vec!["cargo", "check", "--workspace"],
                vec!["echo", "done"],
            ]
        );
        assert!(ts.contains("commands: ["), "{ts}");

        assert_eq!(
            step_by_id("empty-shell").effective_commands(),
            vec![vec!["echo", "ok"]]
        );
        assert_eq!(
            step_by_id("tilde-literal-mid-token").effective_commands(),
            vec![vec!["echo", "foo~bar"]]
        );
        assert_eq!(
            step_by_id("double-escaped-quote").effective_commands(),
            vec![vec!["echo", "a\"b"]]
        );

        for fallback in [
            "pipe",
            "background",
            "redirect",
            "subshell",
            "glob",
            "tilde",
            "var-in-double-quotes",
            "backtick-in-double-quotes",
            "inline-env-assign",
            "inline-env-before-chain",
            "builtin",
            "builtin-at-end",
            "comments-only",
            "unclosed-quote",
            "trailing-escape",
            "multiword-shell",
            "non-posix-shell",
        ] {
            let cmd = step_by_id(fallback).effective_commands();
            assert!(
                matches!(cmd[0].first().map(String::as_str), Some("sh" | "bash")),
                "expected shell fallback for {fallback}, got {cmd:?}"
            );
        }

        // Direct boundary assertions for runner-stripped env keys & helper guards.
        assert!(is_runner_stripped_env_key("sumex_secret_foo"));
        assert!(is_runner_stripped_env_key("PATH"));
        assert!(is_runner_stripped_env_key("AWS_REGION"));
        assert!(!is_runner_stripped_env_key("APP_MODE"));
        assert!(try_parse_zero_shell_commands("echo ok", None, true).is_none());
        assert!(try_parse_zero_shell_commands("echo \0", None, false).is_none());
        assert!(try_parse_zero_shell_commands("echo '${{ github.sha }}'", None, false).is_none());
        assert!(try_parse_zero_shell_commands("echo '${MATRIX_X:-}'", None, false).is_none());
        assert!(try_parse_zero_shell_commands("echo ${{ github.sha }}", None, false).is_none());
        assert!(try_parse_zero_shell_commands("echo ${MATRIX_X:-}", None, false).is_none());
        assert!(try_parse_zero_shell_commands("echo a && ", None, false).is_none());
        assert!(try_parse_zero_shell_commands("&& echo a", None, false).is_none());
        assert!(try_parse_zero_shell_commands("echo 'unclosed", None, false).is_none());
        assert!(try_parse_zero_shell_commands("echo 'a\nb'", None, false).is_none());
    }

    #[test]
    fn issue_422_schedule_stage_and_invalid_cron() {
        let sched_only = r#"
name: Nightly
on:
  schedule:
    - cron: "0 3 * * *"
jobs:
  audit:
    steps:
      - run: echo audit
"#;
        let (ts, rep) = convert_github_actions_yaml_report(sched_only).unwrap();
        assert!(ts.contains("schedule: { cron: \"0 3 * * *\" }"), "{ts}");
        assert!(ts.contains("stage: \"scheduled\""), "{ts}");
        assert!(!ts.contains("// NOTE(import-gha):"), "{ts}");
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        sumex_dsl::evaluate_pipeline_ts(&ts).unwrap();

        let sched_dispatch = r#"
name: Nightly Manual
on:
  schedule:
    - cron: "30 4 * * 1"
  workflow_dispatch:
jobs:
  audit:
    steps:
      - run: echo audit
"#;
        let (ts2, rep2) = convert_github_actions_yaml_report(sched_dispatch).unwrap();
        assert!(ts2.contains("stage: \"scheduled\""), "{ts2}");
        assert!(
            rep2.warnings
                .iter()
                .any(|w| w.contains("workflow_dispatch") && w.contains("scheduled")),
            "{:?}",
            rep2.warnings
        );
        sumex_dsl::evaluate_pipeline_ts(&ts2).unwrap();

        let mixed = r#"
name: Mixed
on:
  push:
    branches: [main]
  schedule:
    - cron: "0 0 * * *"
jobs:
  check:
    steps:
      - run: echo check
"#;
        let (ts3, rep3) = convert_github_actions_yaml_report(mixed).unwrap();
        assert!(ts3.contains("schedule: { cron: \"0 0 * * *\" }"), "{ts3}");
        assert!(ts3.contains("// NOTE(import-gha):"), "{ts3}");
        assert!(
            ts3.contains("assign stage: \"scheduled\" to cron-only steps manually"),
            "{ts3}"
        );
        assert!(
            rep3.warnings.iter().any(|w| w.contains("other triggers")),
            "{:?}",
            rep3.warnings
        );
        let dag3 = sumex_dsl::evaluate_pipeline_ts(&ts3).unwrap();
        assert_eq!(dag3.steps[0].stage, sumex_core::Stage::PrePr);

        let bad_cron = r#"
name: Bad Cron
on:
  schedule:
    - cron: "not a cron"
jobs:
  check:
    steps:
      - run: echo check
"#;
        let (ts4, rep4) = convert_github_actions_yaml_report(bad_cron).unwrap();
        assert!(!ts4.contains("schedule:"), "{ts4}");
        assert!(!ts4.contains("stage: \"scheduled\""), "{ts4}");
        assert!(
            rep4.warnings.iter().any(|w| w.contains("is invalid")),
            "{:?}",
            rep4.warnings
        );
        sumex_dsl::evaluate_pipeline_ts(&ts4).unwrap();
    }

    #[test]
    fn issue_422_unsupported_gha_exprs_todo_sanitization_and_shell_exit_zero() {
        let wf = format!(
            "name: Unsupported Exprs\njobs:\n  exprs:\n    steps:\n      - name: Quoted variants\n        working-directory: \"sub/${{{{ github.event.pull_request.head.sha }}}}\"\n        env:\n          TITLE: \"${{{{ github.event.pull_request.title }}}}\"\n          DUP: \"${{{{ github.event.pull_request.title }}}}\"\n        run: |\n          echo ${{{{ github.sha }}}} \"${{{{ steps.foo.outputs.bar }}}}\" '${{{{ github.ref_name }}}}'\n      - name: Explicit sh quoted variants\n        shell: sh\n        run: echo ${{{{ github.sha }}}} \"${{{{ steps.foo.outputs.bar }}}}\" '${{{{ github.ref_name }}}}'\n      - name: Comment injection\n        run: \"echo \\\"${{{{ a\\r\\nb\\u2028c\\u2029d {} }}}}\\\"\"\n",
            "x".repeat(140)
        );
        let (ts, rep) = convert_github_actions_yaml_report(&wf).unwrap();
        let dag = sumex_dsl::evaluate_pipeline_ts(&ts).unwrap();

        // Deduplicated warnings per step for `github.event.pull_request.title`.
        let title_warns = rep
            .warnings
            .iter()
            .filter(|w| w.contains("github.event.pull_request.title"))
            .count();
        assert_eq!(title_warns, 1, "{:?}", rep.warnings);
        for needle in [
            "github.sha",
            "steps.foo.outputs.bar",
            "github.ref_name",
            "github.event.pull_request.head.sha",
        ] {
            assert!(
                rep.warnings.iter().any(|w| w.contains(needle)),
                "missing warning for {needle}: {:?}",
                rep.warnings
            );
            assert!(
                ts.contains(&format!("// TODO(import-gha): unsupported GitHub Actions expression '${{{{ {needle} }}}}'")),
                "missing TODO comment for {needle} in:\n{ts}"
            );
        }

        // Sanitized single-line TODO comment (no embedded CR/LF/LS/PS and length-capped).
        for line in ts.lines() {
            if let Some(rest) = line.trim().strip_prefix("// TODO(import-gha):") {
                assert!(!rest.contains(['\r', '\n', '\u{2028}', '\u{2029}']));
            }
        }
        let inj_line = ts
            .lines()
            .find(|l| l.contains("a b c d"))
            .expect("sanitized comment line");
        let after_prefix = inj_line
            .split("expression '${{ ")
            .nth(1)
            .unwrap()
            .split(" }}' —")
            .next()
            .unwrap();
        assert!(
            after_prefix.len() <= MAX_TODO_COMMENT_BYTES,
            "len={}",
            after_prefix.len()
        );

        // Live `bash -eo pipefail -c` execution exits 0 when `shell:` is omitted.
        let quoted_step = dag
            .steps
            .iter()
            .find(|s| s.id.ends_with("quoted-variants") && !s.id.contains("explicit-sh"))
            .unwrap();
        let argv = &quoted_step.effective_commands()[0];
        assert_eq!(argv.first().map(String::as_str), Some("bash"));
        assert_eq!(argv.get(1).map(String::as_str), Some("-eo"));
        assert_eq!(argv.get(2).map(String::as_str), Some("pipefail"));
        assert_eq!(argv.get(3).map(String::as_str), Some("-c"));
        let out = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "status={:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("${{ github.sha }}"), "{stdout}");
        assert!(stdout.contains("${{ steps.foo.outputs.bar }}"), "{stdout}");
        assert!(stdout.contains("${{ github.ref_name }}"), "{stdout}");

        // Live POSIX `sh -ec` execution remains tested when `shell: sh` is explicit.
        let sh_step = dag
            .steps
            .iter()
            .find(|s| s.id.contains("explicit-sh"))
            .unwrap();
        let sh_argv = &sh_step.effective_commands()[0];
        assert_eq!(sh_argv.first().map(String::as_str), Some("sh"));
        assert_eq!(sh_argv.get(1).map(String::as_str), Some("-ec"));
        let sh_out = std::process::Command::new(&sh_argv[0])
            .args(&sh_argv[1..])
            .output()
            .unwrap();
        assert!(
            sh_out.status.success(),
            "status={:?} stderr={}",
            sh_out.status,
            String::from_utf8_lossy(&sh_out.stderr)
        );

        // Direct test for unclosed `${{` across single-quoted, double-quoted, and unquoted contexts.
        let mut al = Vec::new();
        let mut warned = HashSet::new();
        let mut warns = Vec::new();
        assert_eq!(
            sanitize_single_line_comment("a\x07b\r\nc\u{2028}d\u{2029}e"),
            "a b c d e"
        );
        assert_eq!(
            rewrite_inline_gha_exprs("s", "'${{ open'", &mut al, &mut warned, &mut warns),
            "'${{ open'"
        );
        assert_eq!(
            rewrite_inline_gha_exprs("s", "\"${{ open\"", &mut al, &mut warned, &mut warns),
            "\"\\${{ open\""
        );
        let open_rewritten =
            rewrite_inline_gha_exprs("s", "${{ open", &mut al, &mut warned, &mut warns);
        assert_eq!(open_rewritten, "'${{' open");
        assert!(al.is_empty());
        assert!(warns.is_empty());
        assert_eq!(
            rewrite_inline_gha_exprs("s", "echo ${{ it's }}", &mut al, &mut warned, &mut warns),
            "echo '${{ it'\\''s }}'"
        );
        assert_eq!(
            rewrite_inline_gha_exprs("s", r#"'a\'${{ x }}"#, &mut al, &mut warned, &mut warns),
            r#"'a\''${{ x }}'"#
        );
        assert_eq!(
            rewrite_inline_gha_exprs("s", r#""\"${{ x }}""#, &mut al, &mut warned, &mut warns),
            r#""\"\${{ x }}""#
        );
        assert_eq!(
            rewrite_inline_gha_exprs("s", r#""it's ${{ x }}""#, &mut al, &mut warned, &mut warns),
            r#""it's \${{ x }}""#
        );
        assert_eq!(
            rewrite_inline_gha_exprs(
                "s",
                r#"'say "hi" ${{ x }}'"#,
                &mut al,
                &mut warned,
                &mut warns
            ),
            r#"'say "hi" ${{ x }}'"#
        );
        assert_eq!(
            rewrite_inline_gha_exprs("s", r#"'a"' ${{ x }}"#, &mut al, &mut warned, &mut warns),
            r#"'a"' '${{ x }}'"#
        );
    }

    #[test]
    fn issue_422_continue_on_error_advisory_leaves_and_matrix_override() {
        let wf = r#"
name: Advisory Leaves
jobs:
  job_coe:
    continue-on-error: true
    steps:
      - name: First non leaf
        run: echo first
      - name: Second overridden false
        continue-on-error: false
        run: echo second
      - name: Third inherits true leaf
        run: echo third
  dyn_coe:
    continue-on-error: "${{ github.event_name == 'schedule' }}"
    strategy:
      matrix:
        mode: [strict, soft]
        include:
          - mode: strict
            allow_fail: "false"
          - mode: soft
            allow_fail: "true"
    steps:
      - name: Dyn step
        continue-on-error: "${{ matrix.allow_fail }}"
        run: echo "${{ matrix.mode }}"
      - name: Empty coe
        continue-on-error: "   "
        run: echo empty
      - name: Explicit dyn step
        continue-on-error: "${{ env.ALLOW_FAIL }}"
        run: echo explicit
"#;
        let (ts, rep) = convert_github_actions_yaml_report(wf).unwrap();
        let dag = sumex_dsl::evaluate_pipeline_ts(&ts).unwrap();

        let step = |needle: &str| {
            dag.steps
                .iter()
                .find(|s| s.id.contains(needle))
                .unwrap_or_else(|| panic!("missing {needle} in:\n{ts}"))
        };
        assert!(step("first-non-leaf").blocking);
        assert!(step("second-overridden-false").blocking);
        assert!(!step("third-inherits-true-leaf").blocking);
        assert!(
            rep.warnings
                .iter()
                .any(|w| w.contains("first-non-leaf") && w.contains("downstream dependents")),
            "{:?}",
            rep.warnings
        );
        assert!(
            rep.warnings
                .iter()
                .any(|w| w.contains("job 'dyn_coe'") && w.contains("dynamic 'continue-on-error'")),
            "{:?}",
            rep.warnings
        );
        assert!(
            rep.warnings.iter().any(|w| {
                w.contains("explicit-dyn-step") && w.contains("dynamic 'continue-on-error'")
            }),
            "{:?}",
            rep.warnings
        );
        assert_eq!(
            rep.warnings
                .iter()
                .filter(|w| w.contains("job 'dyn_coe'") && w.contains("dynamic"))
                .count(),
            1,
            "job dynamic warning must fire once across matrix rows: {:?}",
            rep.warnings
        );

        // Matrix `continue-on-error: ${{ matrix.allow_fail }}` is non-leaf here so stays blocking.
        assert!(step("empty-coe-false-strict").blocking);
        assert!(step("empty-coe-true-soft").blocking);
        assert!(step("explicit-dyn-step-false-strict").blocking);
        assert!(step("explicit-dyn-step-true-soft").blocking);

        // Leaf matrix-expanded continue-on-error flips only matching branch.
        let leaf_matrix = r#"
name: Matrix Leaf
jobs:
  m:
    strategy:
      matrix:
        include:
          - mode: strict
            allow_fail: "false"
          - mode: soft
            allow_fail: "true"
    steps:
      - name: Check
        continue-on-error: "${{ matrix.allow_fail }}"
        run: echo "${{ matrix.mode }}"
"#;
        let (mts, _) = convert_github_actions_yaml_report(leaf_matrix).unwrap();
        let mdag = sumex_dsl::evaluate_pipeline_ts(&mts).unwrap();
        assert!(
            mdag.steps
                .iter()
                .find(|s| s.id.contains("strict"))
                .unwrap()
                .blocking
        );
        assert!(
            !mdag
                .steps
                .iter()
                .find(|s| s.id.contains("soft"))
                .unwrap()
                .blocking
        );

        assert_eq!(
            parse_continue_on_error(Some(&serde_json::json!(42)), &BTreeMap::new(), false),
            ContinueOnError::Unset
        );

        let matrix_if = r#"
name: Matrix If
jobs:
  m:
    strategy:
      matrix:
        os: [ubuntu, macos]
    steps:
      - name: Guarded
        if: runner.os == 'Linux'
        run: echo "${{ matrix.os }}"
"#;
        let (_, if_rep) = convert_github_actions_yaml_report(matrix_if).unwrap();
        let if_warns: Vec<&str> = if_rep
            .warnings
            .iter()
            .filter(|w| w.contains("has an 'if:' condition"))
            .map(String::as_str)
            .collect();
        assert_eq!(if_warns.len(), 1, "{if_warns:?}");
        assert!(if_warns[0].contains("ubuntu"), "{if_warns:?}");
    }

    #[test]
    fn issue_422_language_sized_resources_and_jest_max_workers_validate_clean() {
        let wf = r#"
name: Resources And Jest
jobs:
  sizing:
    steps:
      - name: Rust
        run: cargo test --workspace
      - name: Maven
        run: mvn test
      - name: Gradle
        run: ./gradlew check
      - name: Ts
        run: npx tsc --noEmit
      - name: Go
        run: go test ./...
      - name: Py
        run: pytest -q
      - name: Unknown
        run: echo plain
      - name: Jest bare
        run: jest --ci
      - name: Jest npx
        run: npx jest --ci
      - name: Jest npx sep
        run: npx -- jest --ci
      - name: Jest pnpm
        run: pnpm exec jest
      - name: Jest yarn sep
        run: yarn jest --ci -- --testNamePattern foo
      - name: Jest already bounded
        run: npx jest --maxWorkers=1
      - name: Jest runInBand
        run: npx jest --runInBand
      - name: Vitest untouched
        run: vitest run
      - name: Bun test untouched
        run: bun test
"#;
        let (ts, _) = convert_github_actions_yaml_report(wf).unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".sumex")).unwrap();
        std::fs::write(dir.path().join(".sumex/pipeline.ts"), &ts).unwrap();

        let report =
            crate::validate::validate_pipeline_file(Path::new(".sumex/pipeline.ts"), dir.path());
        assert!(report.ok, "{report:?}");
        assert!(
            report.findings.is_empty(),
            "expected 0 validate findings, got: {:?}",
            report.findings
        );

        let dag = sumex_dsl::evaluate_pipeline_ts(&ts).unwrap();
        let step = |suffix: &str| {
            dag.steps
                .iter()
                .find(|s| s.id.ends_with(suffix))
                .unwrap_or_else(|| panic!("missing {suffix} in:\n{ts}"))
        };

        for heavy in ["rust", "maven", "gradle"] {
            let r = &step(heavy).resources;
            assert_eq!((r.vcpus, r.memory_mb), (4, 4096), "{heavy}");
        }
        for mid in ["ts", "go", "py", "jest-bare"] {
            let r = &step(mid).resources;
            assert_eq!((r.vcpus, r.memory_mb), (2, 2048), "{mid}");
        }
        let unk = &step("unknown").resources;
        assert_eq!((unk.vcpus, unk.memory_mb), (1, 512));

        assert_eq!(
            step("jest-bare").effective_commands(),
            vec![vec!["jest", "--ci", "--maxWorkers=2"]]
        );
        assert_eq!(
            step("jest-npx").effective_commands(),
            vec![vec!["npx", "jest", "--ci", "--maxWorkers=2"]]
        );
        assert_eq!(
            step("jest-npx-sep").effective_commands(),
            vec![vec!["npx", "--", "jest", "--ci", "--maxWorkers=2"]]
        );
        assert_eq!(
            step("jest-pnpm").effective_commands(),
            vec![vec!["pnpm", "exec", "jest", "--maxWorkers=2"]]
        );
        assert_eq!(
            step("jest-yarn-sep").effective_commands(),
            vec![vec![
                "yarn",
                "jest",
                "--ci",
                "--maxWorkers=2",
                "--",
                "--testNamePattern",
                "foo"
            ]]
        );
        assert_eq!(
            step("jest-already-bounded").effective_commands(),
            vec![vec!["npx", "jest", "--maxWorkers=1"]]
        );
        assert_eq!(
            step("jest-runinband").effective_commands(),
            vec![vec!["npx", "jest", "--runInBand"]]
        );
        assert_eq!(
            step("vitest-untouched").effective_commands(),
            vec![vec!["vitest", "run"]]
        );
        assert_eq!(
            step("bun-test-untouched").effective_commands(),
            vec![vec!["bun", "test"]]
        );
    }

    #[test]
    fn issue_457_clamps_long_step_ids_with_deterministic_hash_and_validates() {
        let exact_128 = "a".repeat(sumex_core::dag::MAX_STEP_ID_LEN);
        assert_eq!(clamp_step_id_with_hash(&exact_128, 128), exact_128);
        assert_eq!(clamp_step_id_with_hash("--..--", 128), "step");
        assert_eq!(clamp_step_id_with_hash("", 128), "step");
        let over_128 = format!("--{}-{}--", "alpha".repeat(20), "beta".repeat(20));
        let clamped_a = clamp_step_id_with_hash(&over_128, 128);
        let clamped_b = clamp_step_id_with_hash(&over_128, 128);
        assert_eq!(clamped_a, clamped_b);
        assert_eq!(clamped_a.len(), 128);
        assert!(sumex_core::dag::validate_identifier(&clamped_a).is_ok());

        let mut used = HashSet::new();
        let id1 = allocate_unique_step_id(&over_128, &mut used);
        let id2 = allocate_unique_step_id(&over_128, &mut used);
        let id3 = allocate_unique_step_id(&over_128, &mut used);
        assert_ne!(id1, id2);
        assert_ne!(id2, id3);
        assert!(id2.ends_with("-2") && id2.len() <= 128);
        assert!(id3.ends_with("-3") && id3.len() <= 128);
        for id in [&id1, &id2, &id3] {
            assert!(sumex_core::dag::validate_identifier(id).is_ok(), "{id}");
        }

        let wf = r#"
name: Long Step IDs
jobs:
  build_and_publish_images:
    strategy:
      matrix:
        include:
          - artifact: sumex-worker-polyglot
            dockerfile: deploy/docker/Dockerfile.worker
            target: runtime-polyglot
            image: sumex-worker
            flavor: suffix=-polyglot
            cache_from: |
              type=gha,scope=sumex-worker-polyglot
              type=gha,scope=sumex-worker-shared-base-cache-layer-prefix
          - artifact: sumex-worker-rust
            dockerfile: deploy/docker/Dockerfile.worker
            target: runtime-rust
            image: sumex-worker
            flavor: suffix=-rust
            cache_from: |
              type=gha,scope=sumex-worker-rust
              type=gha,scope=sumex-worker-shared-base-cache-layer-prefix
    steps:
      - name: Build multi-arch image with SBOM and SLSA provenance verification
        run: echo build
"#;

        let (ts, rep) = convert_github_actions_yaml_report(wf).unwrap();
        let dag = sumex_dsl::evaluate_pipeline_ts(&ts).unwrap();
        assert_eq!(rep.step_count, dag.steps.len());
        assert_eq!(dag.steps.len(), 2);

        let mut seen = HashSet::new();
        for st in &dag.steps {
            assert!(
                st.id.len() <= sumex_core::dag::MAX_STEP_ID_LEN,
                "step ID exceeded 128 bytes ({}): {}",
                st.id.len(),
                st.id
            );
            assert!(
                sumex_core::dag::validate_identifier(&st.id).is_ok(),
                "invalid step ID: {}",
                st.id
            );
            assert!(seen.insert(st.id.clone()), "duplicate step ID: {}", st.id);
        }

        let (ts_again, _) = convert_github_actions_yaml_report(wf).unwrap();
        assert_eq!(ts, ts_again);
    }

    #[test]
    fn issue_457_defaults_omitted_shell_to_bash_pipefail_and_preserves_explicit_sh() {
        let wf = r#"
name: Shell Defaults
jobs:
  shells:
    steps:
      - name: Omitted shell bashism
        run: |
          shopt -s nullglob
          echo ok | cat
      - name: Explicit sh
        shell: sh
        run: echo ok | cat
"#;
        let (ts, rep) = convert_github_actions_yaml_report(wf).unwrap();
        let dag = sumex_dsl::evaluate_pipeline_ts(&ts).unwrap();
        assert_eq!(rep.step_count, 2);

        let omitted = dag
            .steps
            .iter()
            .find(|s| s.id.ends_with("omitted-shell-bashism"))
            .unwrap();
        let omitted_cmd = &omitted.effective_commands()[0];
        assert_eq!(
            omitted_cmd.get(..4),
            Some(
                [
                    "bash".to_string(),
                    "-eo".to_string(),
                    "pipefail".to_string(),
                    "-c".to_string()
                ]
                .as_slice()
            ),
            "expected omitted shell to default to bash -eo pipefail -c, got {omitted_cmd:?}"
        );

        let explicit_sh = dag
            .steps
            .iter()
            .find(|s| s.id.ends_with("explicit-sh"))
            .unwrap();
        let sh_cmd = &explicit_sh.effective_commands()[0];
        assert_eq!(
            sh_cmd.get(..2),
            Some(["sh".to_string(), "-ec".to_string()].as_slice()),
            "expected explicit shell: sh to use sh -ec, got {sh_cmd:?}"
        );

        let mut blank_warns = Vec::new();
        let blank_cmd = wrap_in_shell("s", Some("   "), "echo ok".into(), &mut blank_warns);
        assert_eq!(
            blank_cmd.get(..4),
            Some(
                [
                    "bash".to_string(),
                    "-eo".to_string(),
                    "pipefail".to_string(),
                    "-c".to_string()
                ]
                .as_slice()
            )
        );
        assert!(blank_warns.is_empty());
    }

    #[test]
    fn issue_457_filters_stripped_secrets_from_allowlist_and_maps_tag_push_to_release() {
        let wf = r#"
name: Release Workflow
on:
  push:
    tags:
      - "v*"
  workflow_dispatch:
jobs:
  release:
    steps:
      - name: Publish assets
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
          CUSTOM_GH: ${{ secrets.GH_TOK }}
          AWS_REF: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
          ALLOWED_FLAG: ${{ secrets.APP_ALLOWED_KEY }}
        run: |
          echo "${{ secrets.GITHUB_TOKEN }}" "${{ secrets.NPM_TOKEN }}" "${{ secrets.GH_TOK }}" "${{ secrets.AWS_SECRET_ACCESS_KEY }}" "${{ secrets.APP_ALLOWED_KEY }}"
"#;
        let (ts, rep) = convert_github_actions_yaml_report(wf).unwrap();
        let dag = sumex_dsl::evaluate_pipeline_ts(&ts).unwrap();
        assert_eq!(dag.steps.len(), 1);
        let st = &dag.steps[0];
        assert_eq!(st.stage, sumex_core::Stage::Release);
        assert_eq!(st.env_allowlist, vec!["APP_ALLOWED_KEY".to_string()]);
        for forbidden in [
            "GITHUB_TOKEN",
            "NPM_TOKEN",
            "GH_TOK",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            assert!(
                !st.env_allowlist.iter().any(|k| k == forbidden),
                "forbidden secret {forbidden} leaked into env_allowlist: {:?}",
                st.env_allowlist
            );
            let warn_count = rep
                .warnings
                .iter()
                .filter(|w| w.contains(forbidden) && w.contains("env_allowlist"))
                .count();
            assert_eq!(
                warn_count, 1,
                "expected 1 deduplicated warning for {forbidden}, got {:?}",
                rep.warnings
            );
        }
        assert!(
            rep.warnings.iter().any(|w| w.contains("push.tags")
                && w.contains("workflow_dispatch")
                && w.contains("release")),
            "expected push.tags + workflow_dispatch warning, got {:?}",
            rep.warnings
        );

        let tag_only = r#"
name: Tag Only
on:
  push:
    tags: "v*"
jobs:
  pack:
    steps:
      - run: echo pack
"#;
        let (ts_tag, rep_tag) = convert_github_actions_yaml_report(tag_only).unwrap();
        let dag_tag = sumex_dsl::evaluate_pipeline_ts(&ts_tag).unwrap();
        assert_eq!(dag_tag.steps[0].stage, sumex_core::Stage::Release);
        assert!(rep_tag.warnings.is_empty(), "{:?}", rep_tag.warnings);

        let branches_and_tags = r#"
name: Mixed Push
on:
  push:
    branches: [main]
    tags: ["v*"]
jobs:
  ci:
    steps:
      - run: echo ci
"#;
        let (ts_bt, _) = convert_github_actions_yaml_report(branches_and_tags).unwrap();
        let dag_bt = sumex_dsl::evaluate_pipeline_ts(&ts_bt).unwrap();
        assert_eq!(dag_bt.steps[0].stage, sumex_core::Stage::PrePr);
    }
}
