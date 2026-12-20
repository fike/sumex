use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

const MAX_MATRIX_COMBINATIONS: usize = 32;
const MAX_STEP_ID_LEN: usize = 48;

#[derive(Debug)]
struct ImportedStep {
    id: String,
    name: String,
    command: Vec<String>,
    workdir: Option<String>,
    depends_on: Vec<String>,
    env_allowlist: Vec<String>,
    distiller: &'static str,
    is_rust: bool,
    is_ts: bool,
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
    convert_github_actions_yaml_with_label(raw, "<memory>")
}

/// Parses a GitHub Actions workflow YAML (`.github/workflows/ci.yml`) and generates
/// a Sumex `.sumex/pipeline.ts` preserving job dependencies (`needs`), defaults, env,
/// matrix expansions, fail-fast shell flags, and inferred `inputs`.
pub fn import_github_actions(workflow_path: &Path, out_path: &Path) -> Result<usize> {
    let raw = std::fs::read_to_string(workflow_path)
        .with_context(|| format!("failed to read {}", workflow_path.display()))?;
    let label = workflow_path.display().to_string();
    let (ts, count) = convert_github_actions_yaml_with_label(&raw, &label)?;
    write_output_file(out_path, &ts)?;
    Ok(count)
}

fn convert_github_actions_yaml_with_label(
    raw: &str,
    source_label: &str,
) -> Result<(String, usize)> {
    let doc: Value =
        serde_saphyr::from_str(raw).with_context(|| format!("invalid YAML in {source_label}"))?;

    let wf_name = doc
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("imported-gha-ci");

    let on_val = doc.get("on").or_else(|| doc.get("true"));
    let cron_schedule = on_val
        .and_then(|o| o.get("schedule"))
        .and_then(|s| s.as_array())
        .and_then(|seq| seq.first())
        .and_then(|first| first.get("cron"))
        .and_then(|c| c.as_str())
        .map(str::trim)
        .filter(|c| !c.is_empty());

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
        let job_workdir =
            get_defaults_run_str(job_val, "working-directory").or_else(|| wf_workdir.clone());
        let job_shell = get_defaults_run_str(job_val, "shell").or_else(|| wf_shell.clone());
        let job_env = merge_env(&wf_env, extract_env_map(job_val.get("env")));

        let run_steps: Vec<&Value> = job_val
            .get("steps")
            .and_then(|s| s.as_array())
            .map(|steps| {
                steps
                    .iter()
                    .filter(|s| s.get("run").and_then(|r| r.as_str()).is_some())
                    .collect()
            })
            .unwrap_or_default();

        if run_steps.is_empty() {
            prepared_jobs.push(PreparedJob {
                job_id: job_id.clone(),
                raw_needs,
                branches: Vec::new(),
                terminal_step_ids: Vec::new(),
            });
            continue;
        }

        let (has_matrix, matrix_rows) = expand_strategy_matrix(job_val);
        let multi_matrix = matrix_rows.len() > 1;
        let mut branches = Vec::with_capacity(matrix_rows.len());
        let mut terminal_step_ids = Vec::with_capacity(matrix_rows.len());

        for row in &matrix_rows {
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
                if multi_matrix && raw_name.is_none_or(|n| !n.contains("${{")) && !row.is_empty() {
                    let suffix = slugify(&row.values().cloned().collect::<Vec<_>>().join("-"));
                    if !suffix.is_empty() {
                        base_id = format!("{base_id}-{suffix}");
                    }
                }
                let id = allocate_unique_step_id(&base_id, &mut used_ids);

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

                let lower = resolved_run.to_lowercase();
                let is_rust = lower.contains("cargo");
                let is_ts = lower.contains("tsc")
                    || lower.contains("npm")
                    || lower.contains("bun")
                    || lower.contains("pnpm")
                    || lower.contains("yarn");
                let distiller = if is_rust {
                    "cargo"
                } else if lower.contains("tsc") {
                    "tsc"
                } else if lower.contains("pytest") {
                    "pytest"
                } else if lower.contains("go test") || lower.contains("go build") {
                    "go"
                } else {
                    "auto"
                };

                let (command, env_allowlist) =
                    build_shell_command(&resolved_run, shell.as_deref(), &step_env, is_rust);

                branch.push(ImportedStep {
                    id,
                    name: display_name,
                    command,
                    workdir,
                    depends_on: Vec::new(),
                    env_allowlist,
                    distiller,
                    is_rust,
                    is_ts,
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

    let ts = render_pipeline_ts(wf_name, cron_schedule, &imported)?;
    Ok((ts, imported.len()))
}

fn write_output_file(out_path: &Path, contents: &str) -> Result<()> {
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
    imported: &[ImportedStep],
) -> Result<String> {
    let mut ts = String::new();
    ts.push_str("// Auto-imported from GitHub Actions via `sumex import-gha`\n");
    ts.push_str("import { definePipeline, step } from \"@sumex/sdk\";\n\n");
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
        let cmd_json = serde_json::to_string(&st.command)?;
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
        ts.push_str(&format!("      command: {cmd_json},\n"));
        if st.is_rust {
            ts.push_str(
                "      inputs: [\"Cargo.toml\", \"**/Cargo.toml\", \"Cargo.lock\", \"**/*.rs\"],\n",
            );
        } else if st.is_ts {
            ts.push_str(
                "      inputs: [\"package.json\", \"tsconfig.json\", \"**/tsconfig.json\", \"**/*.ts\", \"**/*.tsx\"],\n",
            );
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
        ts.push_str("      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 600000 },\n");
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

fn expand_strategy_matrix(job_val: &Value) -> (bool, Vec<BTreeMap<String, String>>) {
    let Some(matrix_obj) = job_val
        .get("strategy")
        .and_then(|s| s.get("matrix"))
        .and_then(|m| m.as_object())
    else {
        return (false, vec![BTreeMap::new()]);
    };

    let mut axis_keys: Vec<&String> = matrix_obj
        .keys()
        .filter(|k| k.as_str() != "include" && k.as_str() != "exclude")
        .collect();
    axis_keys.sort();

    let mut rows: Vec<BTreeMap<String, String>> = vec![BTreeMap::new()];
    let mut has_axes = false;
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
                let mut cloned = existing.clone();
                cloned.insert((*key).clone(), val.clone());
                next_rows.push(cloned);
                if next_rows.len() >= MAX_MATRIX_COMBINATIONS {
                    break;
                }
            }
            if next_rows.len() >= MAX_MATRIX_COMBINATIONS {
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
            if !matched_existing && rows.len() < MAX_MATRIX_COMBINATIONS {
                rows.push(inc_map);
            }
        }
    }

    if rows.is_empty() {
        rows.push(BTreeMap::new());
    }
    (true, rows)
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

fn extract_allowlisted_expr(val: &str) -> Option<(&'static str, String)> {
    let trimmed = val.trim();
    let inner = trimmed.strip_prefix("${{")?.strip_suffix("}}")?.trim();
    parse_allowlisted_expr_inner(inner)
}

fn rewrite_inline_gha_exprs(script: &str, allowlist: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(script.len());
    let mut rest = script;
    while let Some((before, after)) = rest.split_once("${{") {
        out.push_str(before);
        if let Some((raw_expr, after_close)) = after.split_once("}}") {
            let expr = raw_expr.trim();
            if let Some((kind, ident)) = parse_allowlisted_expr_inner(expr) {
                if kind != "env" && !allowlist.iter().any(|x| x == &ident) {
                    allowlist.push(ident.clone());
                }
                out.push_str(&format!("${{{ident}:-}}"));
            } else {
                out.push_str("${{");
                out.push_str(raw_expr);
                out.push_str("}}");
            }
            rest = after_close;
        } else {
            out.push_str("${{");
            rest = after;
            break;
        }
    }
    out.push_str(rest);
    out
}

fn shell_single_quote(val: &str) -> String {
    format!("'{}'", val.replace('\'', "'\\''"))
}

fn build_shell_command(
    run_cmd: &str,
    shell: Option<&str>,
    env: &BTreeMap<String, String>,
    is_rust: bool,
) -> (Vec<String>, Vec<String>) {
    let mut allowlist = Vec::new();
    if is_rust {
        allowlist.push("CARGO_TARGET_DIR".to_string());
    }

    let mut script_lines = Vec::new();
    let mut deferred_env_lines = Vec::new();
    for (k, v) in env {
        if !is_valid_env_ident(k) {
            continue;
        }
        if let Some((kind, ref_name)) = extract_allowlisted_expr(v) {
            if kind != "env" && !allowlist.iter().any(|x| x == &ref_name) {
                allowlist.push(ref_name.clone());
            }
            if k != &ref_name {
                let line = format!("export {k}=\"${{{ref_name}:-}}\"");
                if kind == "env" {
                    deferred_env_lines.push(line);
                } else {
                    script_lines.push(line);
                }
            }
        } else {
            script_lines.push(format!("export {k}={}", shell_single_quote(v)));
        }
    }
    script_lines.extend(deferred_env_lines);
    script_lines.push(rewrite_inline_gha_exprs(run_cmd, &mut allowlist));
    let final_script = script_lines.join("\n");

    let use_bash = shell
        .map(|s| {
            let first = s
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            first == "bash" || first.ends_with("/bash")
        })
        .unwrap_or(false);

    let command = if use_bash {
        vec![
            "bash".to_string(),
            "-eo".to_string(),
            "pipefail".to_string(),
            "-c".to_string(),
            final_script,
        ]
    } else {
        vec!["sh".to_string(), "-ec".to_string(), final_script]
    };

    (command, allowlist)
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
    if raw.len() > MAX_STEP_ID_LEN {
        let cut = raw.floor_char_boundary(MAX_STEP_ID_LEN);
        raw.get(..cut)
            .unwrap_or(&raw)
            .trim_end_matches('-')
            .to_string()
    } else {
        raw
    }
}

fn allocate_unique_step_id(base: &str, used_ids: &mut HashSet<String>) -> String {
    let base_trimmed = if base.is_empty() { "step" } else { base };
    if used_ids.insert(base_trimmed.to_string()) {
        return base_trimmed.to_string();
    }
    let mut n = 2usize;
    loop {
        let suffix = format!("-{n}");
        let max_prefix = MAX_STEP_ID_LEN.saturating_sub(suffix.len());
        let prefix = if base_trimmed.len() > max_prefix {
            let cut = base_trimmed.floor_char_boundary(max_prefix);
            base_trimmed
                .get(..cut)
                .unwrap_or(base_trimmed)
                .trim_end_matches('-')
        } else {
            base_trimmed
        };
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
"#,
        )
        .unwrap();

        let count = import_github_actions(&wf, &out).unwrap();
        assert_eq!(count, 4);
        let ts = std::fs::read_to_string(&out).unwrap();

        // Fail-fast shell commands (`bash -eo pipefail -c` from workflow defaults, `sh -ec` from job override)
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

        // Workflow defaults (`workdir: "workspace"`) and job/step env propagation (`GLOBAL_FLAG`, `SHARED_VAR='from-job'`)
        assert!(ts.contains("workdir: \"workspace\""));
        assert!(ts.contains("GLOBAL_FLAG='yes'"));
        assert!(ts.contains("SHARED_VAR='from-job'"));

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
  RAW_TOK: ${{ secrets.GH_TOK }}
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
        assert!(ts.contains("\"GH_TOK\""));

        // 2. Literal and secret env bindings emitted BEFORE `${{ env.* }}`-derived bindings.
        let pos_base = ts.find("export BASE_URL='https://example.com'").unwrap();
        let pos_api = ts.find("export API_URL=\\\"${BASE_URL:-}\\\"").unwrap();
        assert!(
            pos_base < pos_api,
            "expected BASE_URL before API_URL in:\n{ts}"
        );
        let pos_raw = ts.find("export RAW_TOK=\\\"${GH_TOK:-}\\\"").unwrap();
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
            }
        }
    }
}
