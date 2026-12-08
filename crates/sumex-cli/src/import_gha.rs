use anyhow::{Context, Result};
use serde_yaml::Value;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug)]
struct ImportedStep {
    id: String,
    name: String,
    run_cmd: String,
    workdir: Option<String>,
    depends_on: Vec<String>,
    distiller: &'static str,
    is_rust: bool,
    is_ts: bool,
}

/// Parses a GitHub Actions workflow YAML (`.github/workflows/ci.yml`) and generates
/// a Sumex `.sumex/pipeline.ts` preserving job dependencies (`needs`) and `run:` steps.
pub fn import_github_actions(workflow_path: &Path, out_path: &Path) -> Result<usize> {
    let raw = std::fs::read_to_string(workflow_path)
        .with_context(|| format!("failed to read {}", workflow_path.display()))?;
    let doc: Value = serde_yaml::from_str(&raw)
        .with_context(|| format!("invalid YAML in {}", workflow_path.display()))?;

    let wf_name = doc
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("imported-gha-ci");

    let on_val = doc
        .get("on")
        .or_else(|| doc.as_mapping().and_then(|m| m.get(Value::Bool(true))));
    let cron_schedule = on_val
        .and_then(|o| o.get("schedule"))
        .and_then(|s| s.as_sequence())
        .and_then(|seq| seq.first())
        .and_then(|first| first.get("cron"))
        .and_then(|c| c.as_str())
        .map(str::trim)
        .filter(|c| !c.is_empty());

    let jobs = doc
        .get("jobs")
        .and_then(|v| v.as_mapping())
        .ok_or_else(|| anyhow::anyhow!("workflow has no 'jobs' section"))?;

    // First pass: map each job_id -> last step id generated for that job (for `needs`)
    let mut job_last_step: HashMap<String, String> = HashMap::new();
    let mut job_order: Vec<(String, &Value)> = Vec::new();
    for (k, v) in jobs {
        if let Some(job_id) = k.as_str() {
            job_order.push((job_id.to_string(), v));
        }
    }

    // Pre-scan step IDs per job so `needs` can resolve regardless of YAML key order
    for (job_id, job_val) in &job_order {
        if let Some(steps) = job_val.get("steps").and_then(|s| s.as_sequence()) {
            let mut idx = 0usize;
            let mut last_id = None;
            for s in steps {
                if s.get("run").and_then(|r| r.as_str()).is_some() {
                    idx += 1;
                    let sid = make_step_id(job_id, s.get("name").and_then(|n| n.as_str()), idx);
                    last_id = Some(sid);
                }
            }
            if let Some(lid) = last_id {
                job_last_step.insert(job_id.clone(), lid);
            }
        }
    }

    let mut imported: Vec<ImportedStep> = Vec::new();
    for (job_id, job_val) in &job_order {
        let needs_deps: Vec<String> = match job_val.get("needs") {
            Some(Value::String(s)) => job_last_step.get(s).cloned().into_iter().collect(),
            Some(Value::Sequence(seq)) => seq
                .iter()
                .filter_map(|v| v.as_str())
                .filter_map(|n| job_last_step.get(n).cloned())
                .collect(),
            _ => vec![],
        };

        let job_workdir = job_val
            .get("defaults")
            .and_then(|d| d.get("run"))
            .and_then(|r| r.get("working-directory"))
            .and_then(|w| w.as_str())
            .map(String::from);

        let Some(steps) = job_val.get("steps").and_then(|s| s.as_sequence()) else {
            continue;
        };

        let mut prev_step_in_job: Option<String> = None;
        let mut idx = 0usize;
        for s in steps {
            let Some(run_cmd) = s.get("run").and_then(|r| r.as_str()) else {
                continue; // skip GHA-only `uses:` actions (checkout, setup-toolchain, cache)
            };
            idx += 1;
            let step_name = s
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("run")
                .to_string();
            let id = make_step_id(job_id, Some(&step_name), idx);
            let workdir = s
                .get("working-directory")
                .and_then(|w| w.as_str())
                .map(String::from)
                .or_else(|| job_workdir.clone());

            let deps = if let Some(prev) = &prev_step_in_job {
                vec![prev.clone()]
            } else {
                needs_deps.clone()
            };

            let lower = run_cmd.to_lowercase();
            let is_rust = lower.contains("cargo");
            let is_ts = lower.contains("tsc") || lower.contains("npm") || lower.contains("bun");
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

            imported.push(ImportedStep {
                id: id.clone(),
                name: step_name,
                run_cmd: run_cmd.trim().to_string(),
                workdir,
                depends_on: deps,
                distiller,
                is_rust,
                is_ts,
            });
            prev_step_in_job = Some(id);
        }
    }

    if imported.is_empty() {
        anyhow::bail!(
            "no executable `run:` steps found in {}",
            workflow_path.display()
        );
    }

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

    for st in &imported {
        let cmd_json = serde_json::to_string(&vec!["sh", "-c", &st.run_cmd])?;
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
            ts.push_str("      inputs: [\"Cargo.toml\", \"Cargo.lock\", \"**/*.rs\"],\n");
            ts.push_str("      env_allowlist: [\"CARGO_TARGET_DIR\"],\n");
        } else if st.is_ts {
            ts.push_str("      inputs: [\"package.json\", \"**/*.ts\", \"**/*.tsx\"],\n");
        }
        ts.push_str(&format!(
            "      distiller: {},\n",
            serde_json::to_string(st.distiller)?
        ));
        ts.push_str("      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 600000 },\n");
        ts.push_str("    }),\n");
    }

    ts.push_str("  ],\n});\n");

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(out_path, ts)?;
    Ok(imported.len())
}

fn make_step_id(job_id: &str, name: Option<&str>, idx: usize) -> String {
    let raw = match name {
        Some(n) if !n.trim().is_empty() => format!("{job_id}-{n}"),
        _ => format!("{job_id}-step-{idx}"),
    };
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
    let slug = slug.trim_matches('-').to_string();
    if slug.len() > 48 {
        slug[..48].trim_end_matches('-').to_string()
    } else if slug.is_empty() {
        format!("step-{idx}")
    } else {
        slug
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
}
