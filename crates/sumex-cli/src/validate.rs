// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
use serde::Serialize;
use std::fmt::Write as _;
use std::path::Path;
use sumex_core::{DagSpec, DistillerKind, IsolationTier, Stage, StepSpec};

pub(crate) const MIN_RUST_OR_POOL_B_TIMEOUT_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ValidateSeverity {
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
pub struct ValidateFinding {
    pub code: &'static str,
    pub severity: ValidateSeverity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    pub message: String,
    pub hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidateReport {
    pub ok: bool,
    pub path: String,
    pub steps: usize,
    pub evals: usize,
    pub findings: Vec<ValidateFinding>,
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

fn prog_basename(tok: &str) -> &str {
    tok.rsplit(['/', '\\']).next().unwrap_or(tok)
}

fn is_vitest_command(step: &StepSpec) -> bool {
    step.effective_commands().iter().any(|argv| {
        argv.iter().any(|tok| {
            matches!(
                prog_basename(tok),
                "vitest" | "vitest.cmd" | "vitest.js" | "vitest.mjs"
            )
        })
    })
}

fn is_bun_test_command(step: &StepSpec) -> bool {
    step.effective_commands().iter().any(|argv| {
        let Some((first, rest)) = argv.split_first() else {
            return false;
        };
        if !matches!(prog_basename(first), "bun" | "bun.exe") {
            return false;
        }
        let mut cur = rest;
        while let Some((tok, tail)) = cur.split_first() {
            if tok == "--" {
                cur = tail;
                break;
            }
            if matches!(
                tok.as_str(),
                "--cwd" | "--config" | "-c" | "--env-file" | "--preload" | "-r"
            ) {
                cur = tail.split_first().map_or(&[], |(_, after)| after);
                continue;
            }
            if tok.starts_with('-') {
                cur = tail;
                continue;
            }
            break;
        }
        cur.first().is_some_and(|tok| tok == "test")
    })
}

pub(crate) fn is_jest_prog_basename(tok: &str) -> bool {
    matches!(prog_basename(tok), "jest" | "jest.cmd" | "jest.js")
}

fn skip_wrapper_flags<'a>(
    rest: &'a [String],
    value_flags: &[&str],
    skip_subcmds: &[&str],
) -> Option<&'a String> {
    let mut cur = rest;
    while let Some((tok, tail)) = cur.split_first() {
        if tok == "--" {
            return tail.first();
        }
        if value_flags.contains(&tok.as_str()) {
            cur = tail.split_first().map_or(&[], |(_, after)| after);
            continue;
        }
        if tok.starts_with('-') || skip_subcmds.contains(&tok.as_str()) {
            cur = tail;
            continue;
        }
        return Some(tok);
    }
    None
}

pub(crate) fn is_jest_command_argv(argv: &[String]) -> bool {
    let Some((first, rest)) = argv.split_first() else {
        return false;
    };
    if is_jest_prog_basename(first) {
        return true;
    }
    match prog_basename(first) {
        "npx" | "npx.cmd" | "bunx" => {
            const NPX_VALUE_FLAGS: &[&str] = &[
                "-p",
                "--package",
                "-c",
                "--call",
                "--cache",
                "--prefix",
                "--userconfig",
                "--node-options",
            ];
            skip_wrapper_flags(rest, NPX_VALUE_FLAGS, &[])
                .is_some_and(|tok| is_jest_prog_basename(tok))
        }
        "pnpm" | "pnpm.cmd" => {
            const PNPM_VALUE_FLAGS: &[&str] =
                &["-C", "--dir", "-F", "--filter", "--prefix", "--package"];
            skip_wrapper_flags(rest, PNPM_VALUE_FLAGS, &["exec", "dlx", "run"])
                .is_some_and(|tok| is_jest_prog_basename(tok))
        }
        "yarn" | "yarn.cmd" => {
            const YARN_VALUE_FLAGS: &[&str] = &["--cwd", "--mode"];
            skip_wrapper_flags(rest, YARN_VALUE_FLAGS, &["exec", "dlx", "run"])
                .is_some_and(|tok| is_jest_prog_basename(tok))
        }
        "node" | "node.exe" => {
            const NODE_VALUE_FLAGS: &[&str] = &[
                "-r",
                "--require",
                "--import",
                "--loader",
                "--experimental-loader",
                "--max-old-space-size",
                "--conditions",
                "-C",
            ];
            skip_wrapper_flags(rest, NODE_VALUE_FLAGS, &[])
                .is_some_and(|tok| is_jest_prog_basename(tok))
        }
        _ => false,
    }
}

fn extract_pm_script_name(argv: &[String]) -> Option<String> {
    let (first, rest) = argv.split_first()?;
    let prog = prog_basename(first);
    if !matches!(
        prog,
        "npm" | "npm.cmd" | "pnpm" | "pnpm.cmd" | "yarn" | "yarn.cmd" | "bun" | "bun.exe"
    ) {
        return None;
    }
    let mut cur = rest;
    while let Some((tok, tail)) = cur.split_first() {
        if tok == "--" {
            return None;
        }
        if matches!(
            tok.as_str(),
            "-C" | "--dir" | "--cwd" | "--prefix" | "-F" | "--filter"
        ) {
            cur = tail.split_first().map_or(&[], |(_, after)| after);
            continue;
        }
        if tok.starts_with('-') {
            cur = tail;
            continue;
        }
        break;
    }
    let (cmd, after_cmd) = cur.split_first()?;
    match cmd.as_str() {
        "test" if !matches!(prog, "bun" | "bun.exe") => Some("test".to_string()),
        "t" if matches!(prog, "npm" | "npm.cmd") => Some("test".to_string()),
        "run" | "run-script" => {
            let script = after_cmd.first()?;
            (!script.starts_with('-') && !script.is_empty()).then(|| script.clone())
        }
        _ => None,
    }
}

fn script_text_uses_non_jest_runner(script: &str) -> bool {
    let tokens: Vec<&str> = script
        .split(|c: char| c.is_whitespace() || matches!(c, '&' | '|' | ';' | '(' | ')' | '\'' | '"'))
        .filter(|t| !t.is_empty())
        .collect();
    let mentions_jest = tokens.iter().any(|t| is_jest_prog_basename(t));
    if mentions_jest {
        return false;
    }
    let mentions_vitest = tokens.iter().any(|t| {
        matches!(
            prog_basename(t),
            "vitest" | "vitest.cmd" | "vitest.js" | "vitest.mjs"
        )
    });
    let mentions_bun_test = tokens.windows(2).any(|w| {
        w.first()
            .is_some_and(|a| matches!(prog_basename(a), "bun" | "bun.exe"))
            && w.get(1) == Some(&"test")
    });
    mentions_vitest || mentions_bun_test
}

fn package_json_script_is_non_jest_runner(step: &StepSpec, repo_root: Option<&Path>) -> bool {
    let Some(root) = repo_root else {
        return false;
    };
    let pkg_path = root.join(step.workdir.trim()).join("package.json");
    let Ok(meta) = std::fs::symlink_metadata(&pkg_path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let (Ok(canon_root), Ok(canon_pkg)) = (
        std::fs::canonicalize(root),
        std::fs::canonicalize(&pkg_path),
    ) else {
        return false;
    };
    if !canon_pkg.starts_with(&canon_root) {
        return false;
    }
    let Ok(raw) = std::fs::read_to_string(&canon_pkg) else {
        return false;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    let Some(scripts) = json.get("scripts").and_then(|v| v.as_object()) else {
        return false;
    };
    step.effective_commands().iter().any(|argv| {
        extract_pm_script_name(argv)
            .and_then(|name| scripts.get(&name))
            .and_then(|v| v.as_str())
            .is_some_and(script_text_uses_non_jest_runner)
    })
}

fn is_jest_step(step: &StepSpec, repo_root: Option<&Path>) -> bool {
    if is_vitest_command(step) || is_bun_test_command(step) {
        return false;
    }
    let explicit_jest_cmd = step
        .effective_commands()
        .iter()
        .any(|argv| is_jest_command_argv(argv));
    if explicit_jest_cmd {
        return true;
    }
    step.distiller == DistillerKind::Jest
        && !package_json_script_is_non_jest_runner(step, repo_root)
}

pub(crate) fn has_jest_worker_bound_argv(argv: &[String]) -> bool {
    argv.iter().any(|tok| {
        tok == "--maxWorkers"
            || tok.starts_with("--maxWorkers=")
            || tok == "--max-workers"
            || tok.starts_with("--max-workers=")
            || tok == "-w"
            || tok
                .strip_prefix("-w")
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
            || matches!(tok.as_str(), "--runInBand" | "--run-in-band" | "-i")
    })
}

fn has_jest_worker_bound(step: &StepSpec) -> bool {
    step.effective_commands()
        .iter()
        .any(|argv| has_jest_worker_bound_argv(argv))
}

pub fn lint_dag_in_repo(dag: &DagSpec, repo_root: Option<&Path>) -> Vec<ValidateFinding> {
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
        if is_jest_step(step, repo_root) && !has_jest_worker_bound(step) {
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

pub fn validate_pipeline_file(path: &Path, repo_root: &Path) -> ValidateReport {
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

    let findings = lint_dag_in_repo(&dag, Some(repo_root));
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

pub fn format_validate_text(report: &ValidateReport) -> String {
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

pub fn format_validate_json(report: &ValidateReport) -> Result<String> {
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

    #[test]
    fn issue_427_validate_jest_wrapper_flags_and_package_json_vitest_bun_detection() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".sumex")).unwrap();
        std::fs::create_dir_all(root.join("apps/vitest")).unwrap();
        std::fs::create_dir_all(root.join("apps/bun")).unwrap();
        std::fs::create_dir_all(root.join("apps/jest")).unwrap();
        std::fs::write(
            root.join("apps/vitest/package.json"),
            r#"{"scripts":{"test":"vitest run"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/bun/package.json"),
            r#"{"scripts":{"test":"bun test"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/jest/package.json"),
            r#"{"scripts":{"test":"jest --ci","unit":"vitest run && jest"}}"#,
        )
        .unwrap();

        let ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "jest-wrapper-edge-cases",
  steps: [
    step("npx-short-p", { command: ["npx", "-p", "@jest/core", "jest", "--ci"] }),
    step("npx-long-pkg", { command: ["npx", "--package", "jest-cli", "jest"] }),
    step("pnpm-dir-exec", { command: ["pnpm", "--dir", "web", "exec", "jest"] }),
    step("yarn-cwd-jest", { command: ["yarn", "--cwd", "app", "jest"] }),
    step("bunx-pkg-jest", { command: ["bunx", "-p", "@jest/core", "jest"] }),
    step("node-jest-bin", { command: ["node", "-r", "dotenv/config", "./node_modules/.bin/jest"] }),
    step("bun-test-direct", { command: ["bun", "test"], distiller: "jest" }),
    step("npm-vitest-pkg", { command: ["npm", "test"], workdir: "apps/vitest", distiller: "jest" }),
    step("pnpm-bun-pkg", { command: ["pnpm", "test"], workdir: "apps/bun", distiller: "jest" }),
    step("npm-jest-pkg", { command: ["npm", "test"], workdir: "apps/jest", distiller: "jest" }),
    step("npm-mixed-pkg", { command: ["npm", "run", "unit"], workdir: "apps/jest", distiller: "jest" })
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
            vec![
                "npx-short-p",
                "npx-long-pkg",
                "pnpm-dir-exec",
                "yarn-cwd-jest",
                "bunx-pkg-jest",
                "node-jest-bin",
                "npm-jest-pkg",
                "npm-mixed-pkg",
            ]
        );

        // Additional boundary cases killing all validate.rs diff mutants.
        assert_eq!(extract_pm_script_name(&["bun".into(), "test".into()]), None);
        assert_eq!(
            extract_pm_script_name(&["npm".into(), "t".into()]).as_deref(),
            Some("test")
        );
        assert_eq!(extract_pm_script_name(&["pnpm".into(), "t".into()]), None);
        assert_eq!(
            extract_pm_script_name(&[
                "pnpm".into(),
                "--dir".into(),
                "apps/vitest".into(),
                "test".into()
            ])
            .as_deref(),
            Some("test")
        );
        assert_eq!(
            extract_pm_script_name(&["npm".into(), "--silent".into(), "test".into()]).as_deref(),
            Some("test")
        );
        assert_eq!(
            extract_pm_script_name(&["npm".into(), "run".into(), "--silent".into()]),
            None
        );
        assert_eq!(
            extract_pm_script_name(&["npm".into(), "run".into(), String::new()]),
            None
        );
        assert_eq!(
            extract_pm_script_name(&["npm".into(), "run-script".into(), "unit".into()]).as_deref(),
            Some("unit")
        );
        assert_eq!(
            extract_pm_script_name(&["bun".into(), "run".into(), "test".into()]).as_deref(),
            Some("test")
        );
        assert_eq!(
            extract_pm_script_name(&["npm".into(), "--".into(), "test".into()]),
            None
        );
        assert!(!script_text_uses_non_jest_runner("bun lint && echo test"));
        assert!(!has_jest_worker_bound_argv(&[
            "jest".into(),
            "-watch".into()
        ]));

        // Root-level package.json, symlinked package.json, dir named package.json, npx --, bun flags.
        std::fs::write(
            root.join("package.json"),
            r#"{"scripts":{"test":"vitest run"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/dir-pkg/package.json")).unwrap();
        #[cfg(unix)]
        {
            std::fs::create_dir_all(root.join("apps/sym-pkg")).unwrap();
            std::os::unix::fs::symlink(
                root.join("apps/vitest/package.json"),
                root.join("apps/sym-pkg/package.json"),
            )
            .unwrap();
        }
        let extra_ts = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "jest-extra-boundaries",
  steps: [
    step("npx-dash-dash-jest", { command: ["npx", "--", "jest"] }),
    step("bun-cwd-test", { command: ["bun", "--cwd", "apps/bun", "test"], distiller: "jest" }),
    step("bun-watch-test", { command: ["bun", "--watch", "test"], distiller: "jest" }),
    step("bun-dash-dash-test", { command: ["bun", "--", "test"], distiller: "jest" }),
    step("npm-t-vitest", { command: ["npm", "t"], workdir: "apps/vitest", distiller: "jest" }),
    step("pnpm-t-vitest", { command: ["pnpm", "t"], workdir: "apps/vitest", distiller: "jest" }),
    step("npm-silent-vitest", { command: ["npm", "--silent", "test"], workdir: "apps/vitest", distiller: "jest" }),
    step("npm-run-flag", { command: ["npm", "run", "--silent"], workdir: "apps/vitest", distiller: "jest" }),
    step("bun-run-vitest", { command: ["bun", "run", "test"], workdir: "apps/vitest", distiller: "jest" }),
    step("root-dot-vitest", { command: ["npm", "test"], workdir: ".", distiller: "jest" }),
    step("root-empty-vitest", { command: ["npm", "test"], workdir: "", distiller: "jest" }),
    step("dir-pkg-warns", { command: ["npm", "test"], workdir: "apps/dir-pkg", distiller: "jest" }),
    step("sym-pkg-warns", { command: ["npm", "test"], workdir: "apps/sym-pkg", distiller: "jest" })
  ]
});"#;
        std::fs::write(root.join(".sumex/extra.ts"), extra_ts).unwrap();
        let extra_report = validate_pipeline_file(Path::new(".sumex/extra.ts"), root);
        assert!(extra_report.ok, "{extra_report:?}");
        let extra_warns: Vec<&str> = extra_report
            .findings
            .iter()
            .filter(|f| f.code == "UNBOUNDED_JEST_WORKERS")
            .filter_map(|f| f.step_id.as_deref())
            .collect();
        let expected_extra = if cfg!(unix) {
            vec![
                "npx-dash-dash-jest",
                "pnpm-t-vitest",
                "npm-run-flag",
                "dir-pkg-warns",
                "sym-pkg-warns",
            ]
        } else {
            vec![
                "npx-dash-dash-jest",
                "pnpm-t-vitest",
                "npm-run-flag",
                "dir-pkg-warns",
            ]
        };
        assert_eq!(extra_warns, expected_extra);
    }
}
