// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
use serde::Serialize;
use std::fmt::Write as _;
use std::path::Path;
use sumex_core::{DagSpec, DistillerKind, IsolationTier, Stage, StepSpec};

pub(crate) const MIN_RUST_OR_POOL_B_TIMEOUT_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ValidateSeverity {
    Warning,
    Error,
}

impl ValidateSeverity {
    fn tag(self) -> &'static str {
        match self {
            Self::Warning => "WARN",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ValidateFinding {
    pub(crate) code: &'static str,
    pub(crate) severity: ValidateSeverity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) step_id: Option<String>,
    pub(crate) message: String,
    pub(crate) hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ValidateReport {
    pub(crate) ok: bool,
    pub(crate) path: String,
    pub(crate) steps: usize,
    pub(crate) evals: usize,
    pub(crate) findings: Vec<ValidateFinding>,
}

fn is_rust_command_prog(prog: &str) -> bool {
    let base = prog.rsplit(['/', '\\']).next().unwrap_or(prog);
    matches!(base, "cargo" | "rustc" | "cargo.exe" | "rustc.exe")
}

fn is_rust_step(step: &StepSpec) -> bool {
    if step.distiller == DistillerKind::Cargo {
        return true;
    }
    step.effective_commands()
        .iter()
        .any(|argv| argv.first().is_some_and(|p| is_rust_command_prog(p)))
}

fn is_pool_b_step(step: &StepSpec) -> bool {
    step.isolation == IsolationTier::EphemeralVm || step.stage == Stage::Release
}

fn has_broad_default_inputs(step: &StepSpec) -> bool {
    step.inputs.iter().any(|pat| {
        let trimmed = pat.trim();
        trimmed == "**/*" || trimmed == "**"
    })
}

fn is_vitest_command(step: &StepSpec) -> bool {
    step.effective_commands().iter().any(|argv| {
        argv.iter().any(|tok| {
            let base = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
            matches!(base, "vitest" | "vitest.cmd" | "vitest.js" | "vitest.mjs")
        })
    })
}

fn is_jest_prog_basename(tok: &str) -> bool {
    let base = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
    matches!(base, "jest" | "jest.cmd" | "jest.js")
}

fn is_jest_command_argv(argv: &[String]) -> bool {
    let Some((first, rest)) = argv.split_first() else {
        return false;
    };
    if is_jest_prog_basename(first) {
        return true;
    }
    let prog = first.rsplit(['/', '\\']).next().unwrap_or(first);
    if matches!(
        prog,
        "npx" | "npx.cmd" | "pnpm" | "pnpm.cmd" | "yarn" | "yarn.cmd" | "bunx"
    ) {
        return rest
            .iter()
            .filter(|tok| !tok.starts_with('-') && !matches!(tok.as_str(), "exec" | "dlx" | "run"))
            .take(1)
            .any(|tok| is_jest_prog_basename(tok));
    }
    false
}

fn is_jest_step(step: &StepSpec) -> bool {
    !is_vitest_command(step)
        && (step.distiller == DistillerKind::Jest
            || step
                .effective_commands()
                .iter()
                .any(|argv| is_jest_command_argv(argv)))
}

fn has_jest_worker_bound(step: &StepSpec) -> bool {
    step.effective_commands().iter().any(|argv| {
        argv.iter().any(|tok| {
            tok == "--maxWorkers"
                || tok.starts_with("--maxWorkers=")
                || tok == "--max-workers"
                || tok.starts_with("--max-workers=")
                || tok == "-w"
                || tok.strip_prefix("-w").is_some_and(|rest| {
                    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                })
                || matches!(tok.as_str(), "--runInBand" | "--run-in-band" | "-i")
        })
    })
}

pub(crate) fn lint_dag(dag: &DagSpec) -> Vec<ValidateFinding> {
    let mut findings = Vec::new();
    for step in &dag.steps {
        if step.ast_early_cutoff.enabled && has_broad_default_inputs(step) {
            findings.push(ValidateFinding {
                code: "AST_CUTOFF_BROAD_INPUTS",
                severity: ValidateSeverity::Warning,
                step_id: Some(step.id.clone()),
                message: format!(
                    "step '{}' enables ast_early_cutoff with broad inputs {:?}",
                    step.id, step.inputs
                ),
                hint: "Narrow `inputs` to explicit source/manifest globs (e.g. [\"src/**/*.rs\", \"Cargo.toml\", \"Cargo.lock\"]) so unrelated edits do not bust AST early cutoff."
                    .to_string(),
            });
        }
        if step.resources.timeout_ms < MIN_RUST_OR_POOL_B_TIMEOUT_MS
            && (is_rust_step(step) || is_pool_b_step(step))
        {
            findings.push(ValidateFinding {
                code: "SHORT_RUST_OR_POOL_B_TIMEOUT",
                severity: ValidateSeverity::Warning,
                step_id: Some(step.id.clone()),
                message: format!(
                    "step '{}' has timeout_ms={} (< {} ms) on a Rust or Pool B/release step",
                    step.id, step.resources.timeout_ms, MIN_RUST_OR_POOL_B_TIMEOUT_MS
                ),
                hint: "Increase `resources.timeout_ms` to at least 300000 (5 min) to avoid cold compilation or ephemeral Kata VM timeouts."
                    .to_string(),
            });
        }
        if is_jest_step(step) && !has_jest_worker_bound(step) {
            let vcpus = step.resources.vcpus.max(1);
            findings.push(ValidateFinding {
                code: "UNBOUNDED_JEST_WORKERS",
                severity: ValidateSeverity::Warning,
                step_id: Some(step.id.clone()),
                message: format!(
                    "step '{}' runs Jest without bounding worker concurrency (resources.vcpus={}, memory_mb={})",
                    step.id, vcpus, step.resources.memory_mb
                ),
                hint: format!(
                    "Pass '--maxWorkers={vcpus}' (or '--runInBand') so Jest does not spawn host-CPU-count workers inside a cgroup v2 sandbox."
                ),
            });
        }
    }
    findings
}

fn error_report(path: &Path, code: &'static str, message: String, hint: &str) -> ValidateReport {
    ValidateReport {
        ok: false,
        path: path.display().to_string(),
        steps: 0,
        evals: 0,
        findings: vec![ValidateFinding {
            code,
            severity: ValidateSeverity::Error,
            step_id: None,
            message,
            hint: hint.to_string(),
        }],
    }
}

pub(crate) fn validate_pipeline_file(path: &Path, repo_root: &Path) -> ValidateReport {
    let target = if path.is_absolute() {
        path.to_path_buf()
    } else {
        repo_root.join(path)
    };
    let meta = match std::fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) => {
            return error_report(
                &target,
                "PIPELINE_IO_ERROR",
                format!("cannot inspect {}: {e}", target.display()),
                "Pass an existing pipeline file via `--file` or run `sumex init` to create `.sumex/pipeline.ts`.",
            );
        }
    };
    if meta.file_type().is_symlink() {
        return error_report(
            &target,
            "PIPELINE_SYMLINK_REJECTED",
            format!("refusing symlink pipeline path {}", target.display()),
            "Replace the symlink with a regular `.sumex/pipeline.ts` file inside the repository.",
        );
    }
    if !meta.is_file() {
        return error_report(
            &target,
            "PIPELINE_NOT_FILE",
            format!("pipeline path {} is not a regular file", target.display()),
            "Pass the path to a `.sumex/pipeline.ts` file via `--file`.",
        );
    }
    if !path.is_absolute() {
        let Ok(canon_root) = std::fs::canonicalize(repo_root) else {
            return error_report(
                &target,
                "PIPELINE_IO_ERROR",
                format!(
                    "cannot canonicalize repository root {}",
                    repo_root.display()
                ),
                "Run `sumex validate` from a readable repository directory.",
            );
        };
        let Ok(canon_target) = std::fs::canonicalize(&target) else {
            return error_report(
                &target,
                "PIPELINE_IO_ERROR",
                format!("cannot canonicalize pipeline path {}", target.display()),
                "Verify permissions on the pipeline file and its parent directories.",
            );
        };
        if !canon_target.starts_with(&canon_root) {
            return error_report(
                &target,
                "PIPELINE_PATH_ESCAPE",
                format!(
                    "relative pipeline path {} escapes repository root {}",
                    target.display(),
                    canon_root.display()
                ),
                "Keep relative `--file` paths contained within the repository root.",
            );
        }
    }

    let source = match std::fs::read_to_string(&target) {
        Ok(s) => s,
        Err(e) => {
            return error_report(
                &target,
                "PIPELINE_IO_ERROR",
                format!("cannot read {}: {e}", target.display()),
                "Ensure the pipeline file is valid UTF-8 and readable.",
            );
        }
    };

    let dag = match sumex_dsl::evaluate_pipeline_ts(&source) {
        Ok(dag) => dag,
        Err(err) => {
            return error_report(
                &target,
                "PIPELINE_DAG_ERROR",
                err.to_string(),
                "Fix the TypeScript syntax, @sumex/sdk contract, or DAG validation error before submitting a run.",
            );
        }
    };

    let findings = lint_dag(&dag);
    let ok = !findings
        .iter()
        .any(|f| f.severity == ValidateSeverity::Error);
    ValidateReport {
        ok,
        path: target.display().to_string(),
        steps: dag.steps.len(),
        evals: dag.evals.len(),
        findings,
    }
}

pub(crate) fn format_validate_text(report: &ValidateReport) -> String {
    let mut out = String::new();
    let status = if report.ok { "OK" } else { "FAILED" };
    let _ = writeln!(
        out,
        "Pipeline validation {status}: {} ({} step(s), {} eval(s), {} finding(s))",
        report.path,
        report.steps,
        report.evals,
        report.findings.len()
    );
    for finding in &report.findings {
        let step_suffix = finding
            .step_id
            .as_deref()
            .map(|s| format!(" [step:{s}]"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  [{}] {}{}: {}",
            finding.severity.tag(),
            finding.code,
            step_suffix,
            finding.message
        );
        let _ = writeln!(out, "    hint: {}", finding.hint);
    }
    out
}

pub(crate) fn format_validate_json(report: &ValidateReport) -> Result<String> {
    let mut s = serde_json::to_string_pretty(report)?;
    s.push('\n');
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_305_validate_catches_dag_errors_broad_ast_inputs_and_short_timeouts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".sumex")).unwrap();

        // 1. Valid pipeline with both lint warnings.
        let warn_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "warn-demo",
  steps: [
    step("rust-fast", {
      command: ["/usr/bin/cargo", "test"],
      ast_early_cutoff: { enabled: true },
      resources: { timeout_ms: 299999 }
    }),
    step("pool-b-exact-boundary", {
      command: ["echo", "ok"],
      isolation: "ephemeral_vm",
      resources: { timeout_ms: 300000 }
    }),
    step("release-short", {
      command: ["echo", "rel"],
      stage: "release",
      resources: { timeout_ms: 60000 }
    }),
    step("narrow-ast", {
      command: ["cargo", "check"],
      distiller: "cargo",
      inputs: ["src/**/*.rs", "Cargo.toml"],
      ast_early_cutoff: { enabled: true },
      resources: { timeout_ms: 300000 }
    }),
    step("broad-double-star", {
      command: ["echo", "b"],
      inputs: ["**"],
      ast_early_cutoff: { enabled: true }
    })
  ]
});"#;
        std::fs::write(root.join(".sumex/pipeline.ts"), warn_ts).unwrap();
        let report = validate_pipeline_file(Path::new(".sumex/pipeline.ts"), root);
        assert!(report.ok, "{report:?}");
        assert_eq!(report.steps, 5);
        assert_eq!(report.evals, 0);
        let codes: Vec<(&str, Option<&str>)> = report
            .findings
            .iter()
            .map(|f| (f.code, f.step_id.as_deref()))
            .collect();
        assert_eq!(
            codes,
            vec![
                ("AST_CUTOFF_BROAD_INPUTS", Some("rust-fast")),
                ("SHORT_RUST_OR_POOL_B_TIMEOUT", Some("rust-fast")),
                ("SHORT_RUST_OR_POOL_B_TIMEOUT", Some("release-short")),
                ("AST_CUTOFF_BROAD_INPUTS", Some("broad-double-star")),
            ]
        );
        let txt = format_validate_text(&report);
        assert!(txt.contains("Pipeline validation OK:"));
        assert!(txt.contains("[WARN] AST_CUTOFF_BROAD_INPUTS [step:rust-fast]"));
        assert!(txt.contains("[WARN] SHORT_RUST_OR_POOL_B_TIMEOUT [step:release-short]"));
        let json_str = format_validate_json(&report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["findings"].as_array().unwrap().len(), 4);

        // 2. Broken DAG (unknown dependency) fails validation.
        let bad_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "bad-demo",
  steps: [step("a", { command: ["true"], depends_on: ["missing"] })]
});"#;
        let bad_path = root.join(".sumex/bad.ts");
        std::fs::write(&bad_path, bad_ts).unwrap();
        let bad_report = validate_pipeline_file(&bad_path, root);
        assert!(!bad_report.ok);
        assert_eq!(bad_report.findings[0].code, "PIPELINE_DAG_ERROR");
        assert!(format_validate_text(&bad_report).contains("FAILED"));

        // 3. Missing, directory, and relative traversal paths fail closed.
        let missing = validate_pipeline_file(Path::new(".sumex/nope.ts"), root);
        assert!(!missing.ok);
        assert_eq!(missing.findings[0].code, "PIPELINE_IO_ERROR");

        let is_dir = validate_pipeline_file(Path::new(".sumex"), root);
        assert!(!is_dir.ok);
        assert_eq!(is_dir.findings[0].code, "PIPELINE_NOT_FILE");

        let outer = tempfile::tempdir().unwrap();
        let outer_file = outer.path().join("outside.ts");
        std::fs::write(&outer_file, warn_ts).unwrap();
        let rel_escape = Path::new("..")
            .join(outer.path().file_name().unwrap())
            .join("outside.ts");
        let escape_report = validate_pipeline_file(&rel_escape, root);
        assert!(!escape_report.ok);
        assert_eq!(escape_report.findings[0].code, "PIPELINE_PATH_ESCAPE");

        // 4. Symlink rejected even inside repo.
        #[cfg(unix)]
        {
            let sym = root.join(".sumex/link.ts");
            std::os::unix::fs::symlink(root.join(".sumex/pipeline.ts"), &sym).unwrap();
            let sym_report = validate_pipeline_file(&sym, root);
            assert!(!sym_report.ok);
            assert_eq!(sym_report.findings[0].code, "PIPELINE_SYMLINK_REJECTED");
        }
    }

    #[test]
    fn issue_401_validate_warns_on_unbounded_jest_workers_and_skips_bounded_or_vitest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".sumex")).unwrap();

        let ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "jest-lint",
  steps: [
    step("jest-unbounded-npm", {
      command: ["npm", "test", "--", "--watchAll=false"],
      distiller: "jest",
      inputs: ["package.json"],
      resources: { vcpus: 4, memory_mb: 2048, timeout_ms: 180000 }
    }),
    step("jest-unbounded-npx", {
      command: ["npx", "--yes", "jest", "--ci"],
      inputs: ["package.json"],
      resources: { vcpus: 2, memory_mb: 1024, timeout_ms: 180000 }
    }),
    step("jest-max-eq", {
      command: ["npm", "test", "--", "--maxWorkers=4"],
      distiller: "jest",
      inputs: ["package.json"]
    }),
    step("jest-max-split", {
      command: ["npx", "jest", "--maxWorkers", "2"],
      inputs: ["package.json"]
    }),
    step("jest-kebab-eq", {
      command: ["npx", "jest", "--max-workers=2"],
      inputs: ["package.json"]
    }),
    step("jest-short-w", {
      command: ["npx", "jest", "-w", "2"],
      inputs: ["package.json"]
    }),
    step("jest-short-w-attached", {
      command: ["npx", "jest", "-w4"],
      inputs: ["package.json"]
    }),
    step("jest-in-band", {
      command: ["npm", "test", "--", "--runInBand"],
      distiller: "jest",
      inputs: ["package.json"]
    }),
    step("jest-flag-i", {
      command: ["npx", "jest", "-i"],
      inputs: ["package.json"]
    }),
    step("vitest-ok", {
      command: ["npx", "vitest", "run"],
      distiller: "jest",
      inputs: ["package.json"]
    })
  ]
});"#;
        std::fs::write(root.join(".sumex/pipeline.ts"), ts).unwrap();
        let report = validate_pipeline_file(Path::new(".sumex/pipeline.ts"), root);
        assert!(report.ok, "{report:?}");
        let jest_warnings: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.code == "UNBOUNDED_JEST_WORKERS")
            .filter_map(|f| f.step_id.as_deref())
            .collect();
        assert_eq!(
            jest_warnings,
            vec!["jest-unbounded-npm", "jest-unbounded-npx"]
        );
        assert!(report.findings[0].hint.contains("--maxWorkers=4"));
        assert!(report.findings[1].hint.contains("--maxWorkers=2"));
    }
}
