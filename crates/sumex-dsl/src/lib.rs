use oxc_allocator::Allocator;
use oxc_codegen::Codegen;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::SourceType;
use oxc_transformer::{TransformOptions, Transformer};
use regex::Regex;
use rquickjs::{Context, Runtime};
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use sumex_core::DagSpec;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DslError {
    #[error("TypeScript parse errors: {0}")]
    ParseError(String),
    #[error("TypeScript transform errors: {0}")]
    TransformError(String),
    #[error("JS sandbox execution error: {0}")]
    SandboxError(String),
    #[error("invalid DAG JSON produced by pipeline: {0}")]
    InvalidDagJson(String),
    #[error("DAG validation failed: {0}")]
    DagValidation(#[from] sumex_core::DagError),
}

const SDK_PRELUDE: &str = r#"
// Deterministic sandbox overrides
Math.random = () => 0.0;
Date.now = () => 0;

function step(id, config) {
  return Object.assign({ id: id }, config);
}

function definePipeline(config) {
  return Object.assign({ schema_version: "1.0" }, config);
}

function parallel(steps) {
  return steps;
}

function evalStep(id, config) {
  return Object.assign({ id: id }, config);
}
"#;

/// Transpiles `.sumex/pipeline.ts` in memory via `oxc` (zero external Node/Bun/Deno)
/// and evaluates it inside an isolated, deterministic `rquickjs` sandbox.
pub fn evaluate_pipeline_ts(ts_source: &str) -> Result<DagSpec, DslError> {
    let js = transpile_ts_to_js(ts_source)?;
    let wrapped = wrap_for_sandbox(&js);
    let json_str = eval_in_sandbox(&wrapped, Duration::from_millis(200))?;
    let dag: DagSpec =
        serde_json::from_str(&json_str).map_err(|e| DslError::InvalidDagJson(e.to_string()))?;
    dag.validate_and_plan()?;
    Ok(dag)
}

/// Transpiles TypeScript source to plain JavaScript using `oxc`.
pub fn transpile_ts_to_js(ts_source: &str) -> Result<String, DslError> {
    let allocator = Allocator::default();
    let source_type = SourceType::ts();
    let parser_ret = Parser::new(&allocator, ts_source, source_type).parse();
    if !parser_ret.diagnostics.is_empty() {
        let msgs: Vec<String> = parser_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect();
        return Err(DslError::ParseError(msgs.join("; ")));
    }

    let mut program = parser_ret.program;
    let scoping = SemanticBuilder::new()
        .build(&program)
        .semantic
        .into_scoping();

    let transform_ret = Transformer::new(
        &allocator,
        Path::new("pipeline.ts"),
        &TransformOptions::default(),
    )
    .build_with_scoping(scoping, &mut program);

    if !transform_ret.diagnostics.is_empty() {
        let msgs: Vec<String> = transform_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect();
        return Err(DslError::TransformError(msgs.join("; ")));
    }

    Ok(Codegen::new().build(&program).code)
}

fn wrap_for_sandbox(js: &str) -> String {
    // Strip `import ... from "@sumex/sdk";` and rewrite `export default` to `const __SUMEX_EXPORT__ =`
    let import_re =
        Regex::new(r#"(?m)^\s*import\s+[^;]+from\s+["']@sumex/sdk["']\s*;?\s*$"#).unwrap();
    let cleaned = import_re.replace_all(js, "");

    let export_re = Regex::new(r"(?m)^\s*export\s+default\s+").unwrap();
    let body = export_re.replace(&cleaned, "const __SUMEX_EXPORT__ = ");

    format!(
        "{SDK_PRELUDE}\n(function() {{\n{body}\nreturn JSON.stringify(__SUMEX_EXPORT__);\n}})()"
    )
}

fn eval_in_sandbox(script: &str, timeout: Duration) -> Result<String, DslError> {
    let runtime = Runtime::new().map_err(|e| DslError::SandboxError(e.to_string()))?;
    runtime.set_memory_limit(16 * 1024 * 1024); // 16 MiB
    runtime.set_max_stack_size(512 * 1024); // 512 KiB

    let start = Instant::now();
    let timed_out = Arc::new(AtomicBool::new(false));
    let timed_out_clone = timed_out.clone();
    runtime.set_interrupt_handler(Some(Box::new(move || {
        if start.elapsed() > timeout {
            timed_out_clone.store(true, Ordering::Relaxed);
            true
        } else {
            false
        }
    })));

    let ctx = Context::full(&runtime).map_err(|e| DslError::SandboxError(e.to_string()))?;
    let result: Result<String, DslError> = ctx.with(|ctx| {
        ctx.eval::<String, _>(script).map_err(|e| {
            if timed_out.load(Ordering::Relaxed) {
                DslError::SandboxError(format!("execution timed out after {:?}", timeout))
            } else {
                DslError::SandboxError(e.to_string())
            }
        })
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transpiles_and_evaluates_typescript_pipeline() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";

            const targetCrate: string = "sumex-core";

            export default definePipeline({
                name: "demo-ci",
                steps: [
                    step("check", {
                        command: ["cargo", "check", "-p", targetCrate],
                        inputs: ["Cargo.toml", "crates/**/*.rs"],
                        resources: { vcpus: 2, memory_mb: 1024, timeout_ms: 30000 }
                    }),
                    step("test", {
                        depends_on: ["check"],
                        command: ["cargo", "test", "-p", targetCrate],
                    })
                ]
            });
        "#;

        let dag = evaluate_pipeline_ts(ts).expect("TS pipeline should evaluate");
        assert_eq!(dag.schema_version, "1.0");
        assert_eq!(dag.name, "demo-ci");
        assert_eq!(dag.steps.len(), 2);
        assert_eq!(
            dag.steps[0].command,
            vec!["cargo", "check", "-p", "sumex-core"]
        );
        assert_eq!(dag.steps[1].depends_on, vec!["check"]);
    }

    #[test]
    fn blocks_infinite_loop_via_timeout() {
        let ts = r#"
            while (true) {}
            export default { name: "never", steps: [] };
        "#;
        let err = evaluate_pipeline_ts(ts).unwrap_err();
        assert!(err.to_string().contains("timed out") || err.to_string().contains("interrupted"));
    }

    #[test]
    fn evaluates_parallel_and_eval_step_helpers() {
        let ts = r#"
            import { definePipeline, step, parallel, evalStep } from "@sumex/sdk";

            export default definePipeline({
                name: "eval-ci",
                steps: [
                    ...parallel([
                        step("a", { command: ["echo", "a"] }),
                        step("b", { command: ["echo", "b"] }),
                    ]),
                ],
                evals: [
                    evalStep("judge", {
                        depends_on: ["a", "b"],
                        rubric: "Check safety",
                        blocking: true,
                    }),
                ],
            });
        "#;

        let dag = evaluate_pipeline_ts(ts).expect("parallel and evalStep should evaluate");
        assert_eq!(dag.steps.len(), 2);
        assert_eq!(dag.steps[0].id, "a");
        assert_eq!(dag.steps[1].id, "b");
        assert_eq!(dag.evals.len(), 1);
        assert_eq!(dag.evals[0].id, "judge");
        assert!(dag.evals[0].blocking);
    }

    #[test]
    fn evaluates_interface_inputs_and_rejects_missing_depends_on() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";

            export default definePipeline({
                name: "interface-ci",
                steps: [
                    step("core", {
                        command: ["cargo", "test", "-p", "core"],
                        inputs: ["crates/core/**/*.rs"],
                    }),
                    step("app", {
                        depends_on: ["core"],
                        command: ["cargo", "test", "-p", "app"],
                        inputs: ["crates/app/**/*.rs"],
                        interface_inputs: ["crates/core/**/*.rs"],
                        ast_early_cutoff: { enabled: true, languages: ["rust"] },
                    }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).expect("pipeline with interface_inputs should evaluate");
        assert_eq!(dag.steps[1].interface_inputs, vec!["crates/core/**/*.rs"]);
        assert_eq!(
            dag.upstream_interface_inputs("app"),
            vec!["crates/core/**/*.rs"]
        );

        let bad_ts = r#"
            import { definePipeline, step } from "@sumex/sdk";
            export default definePipeline({
                name: "bad",
                steps: [
                    step("app", {
                        command: ["cargo", "test", "-p", "app"],
                        inputs: ["crates/app/**/*.rs"],
                        interface_inputs: ["crates/core/**/*.rs"],
                    }),
                ],
            });
        "#;
        assert!(evaluate_pipeline_ts(bad_ts).is_err());
    }
}
