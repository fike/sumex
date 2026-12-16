use oxc_allocator::Allocator;
use oxc_codegen::Codegen;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType};
use oxc_transformer::{TransformOptions, Transformer};
use rquickjs::{Coerced, Context, Exception, Runtime};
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
(function() {
  const OriginalDate = globalThis.Date;
  function DeterministicDate(...args) {
    if (!new.target) {
      return new OriginalDate(0).toUTCString();
    }
    if (args.length === 0) {
      return new OriginalDate(0);
    }
    if (args.length === 1) {
      return new OriginalDate(args[0]);
    }
    return new OriginalDate(OriginalDate.UTC(...args));
  }
  DeterministicDate.prototype = OriginalDate.prototype;
  Object.defineProperty(OriginalDate.prototype, "constructor", {
    value: DeterministicDate,
    writable: true,
    configurable: true,
  });
  DeterministicDate.now = () => 0;
  DeterministicDate.parse = OriginalDate.parse;
  DeterministicDate.UTC = OriginalDate.UTC;
  globalThis.Date = DeterministicDate;
})();
Object.defineProperty(globalThis, "performance", {
  value: Object.freeze({
    timeOrigin: 0,
    now: () => 0,
  }),
  writable: false,
  configurable: false,
});

function __validateArgv(stepId, argv, label) {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new Error(`step '${stepId}' has empty ${label}`);
  }
  for (const arg of argv) {
    if (typeof arg !== "string") {
      throw new Error(`step '${stepId}' ${label} entries must be strings`);
    }
    if (arg.includes("\0")) {
      throw new Error(`step '${stepId}' ${label} argument contains NUL byte`);
    }
  }
  if (argv[0].trim().length === 0) {
    throw new Error(`step '${stepId}' has blank program in ${label}`);
  }
}

function __validateStaticEnv(stepId, env) {
  if (env === undefined) {
    return;
  }
  if (env === null || typeof env !== "object" || Array.isArray(env)) {
    throw new Error(`step '${stepId}' env must be a plain string record`);
  }
  for (const [key, value] of Object.entries(env)) {
    if (key.length === 0 || /\s/.test(key) || key.includes("=") || key.includes("\0")) {
      throw new Error(`step '${stepId}' has invalid env key '${key}'`);
    }
    if (typeof value !== "string" || value.includes("\0")) {
      throw new Error(`step '${stepId}' has invalid env value for '${key}'`);
    }
  }
}

function step(id, config) {
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    throw new Error(`step '${id}' config must be an object`);
  }
  if (config.command !== undefined && !Array.isArray(config.command)) {
    throw new Error(`step '${id}' command must be an array of strings`);
  }
  if (config.commands !== undefined && !Array.isArray(config.commands)) {
    throw new Error(`step '${id}' commands must be an array of string arrays`);
  }
  const hasCommand = Array.isArray(config.command) && config.command.length > 0;
  const hasCommands = Array.isArray(config.commands) && config.commands.length > 0;
  if (hasCommand && hasCommands) {
    throw new Error(`step '${id}' cannot specify both 'command' and 'commands'`);
  }
  if (!hasCommand && !hasCommands) {
    throw new Error(`step '${id}' must specify either 'command' or 'commands'`);
  }
  if (hasCommand) {
    __validateArgv(id, config.command, "command");
  }
  if (hasCommands) {
    for (const subcmd of config.commands) {
      __validateArgv(id, subcmd, "commands entry");
    }
  }
  __validateStaticEnv(id, config.env);
  return Object.assign({}, config, { id: id });
}

function definePipeline(config) {
  return Object.assign({}, config, { schema_version: "1.0" });
}

function parallel(steps) {
  return steps;
}

function evalStep(id, config) {
  return Object.assign({}, config, { id: id });
}

const __SUMEX_SDK__ = Object.freeze({
  step: step,
  definePipeline: definePipeline,
  parallel: parallel,
  evalStep: evalStep,
});
"#;

/// Transpiles `.sumex/pipeline.ts` in memory via `oxc` (zero external Node/Bun/Deno)
/// and evaluates it inside an isolated, deterministic `rquickjs` sandbox.
pub fn evaluate_pipeline_ts(ts_source: &str) -> Result<DagSpec, DslError> {
    let js = transpile_ts_to_js(ts_source)?;
    let wrapped = wrap_for_sandbox(&js)?;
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

fn skip_ws_and_comments(js: &str, comment_spans: &[(usize, usize)], mut pos: usize) -> usize {
    loop {
        while let Some(ch) = js.get(pos..).and_then(|s| s.chars().next()) {
            if ch.is_whitespace() {
                pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if let Some(&(_, end)) = comment_spans
            .iter()
            .find(|&&(start, end)| pos >= start && pos < end)
        {
            pos = end;
            continue;
        }
        break;
    }
    pos
}

fn mask_comments(src: &str, base_offset: usize, comment_spans: &[(usize, usize)]) -> String {
    let mut bytes = src.as_bytes().to_vec();
    let range_end = base_offset + bytes.len();
    for &(c_start, c_end) in comment_spans {
        if c_end <= base_offset || c_start >= range_end {
            continue;
        }
        let rel_start = c_start.saturating_sub(base_offset);
        let rel_end = c_end.min(range_end) - base_offset;
        if let Some(slice) = bytes.get_mut(rel_start..rel_end) {
            slice.fill(b' ');
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn resolve_named_import_key(
    js: &str,
    stmt_start: usize,
    local_start: usize,
    local_name: &str,
    comment_spans: &[(usize, usize)],
) -> String {
    let clean = mask_comments(
        js.get(stmt_start..local_start).unwrap_or_default(),
        stmt_start,
        comment_spans,
    );
    let trimmed = clean.trim_end();
    if trimmed.ends_with(',') || trimmed.ends_with('{') {
        return local_name.to_string();
    }
    let Some(before_as_raw) = trimmed.strip_suffix("as") else {
        return local_name.to_string();
    };
    let before_as = before_as_raw.trim_end();
    if let Some(quote) = before_as
        .chars()
        .next_back()
        .filter(|&c| c == '"' || c == '\'')
        && let Some(inner) = before_as.strip_suffix(quote)
        && let Some((_, quoted_key)) = inner.rsplit_once(quote)
    {
        return quoted_key.to_string();
    }
    let imported = before_as
        .rsplit_once(|ch: char| ch.is_whitespace() || ch == ',' || ch == '{')
        .map_or(before_as, |(_, name)| name)
        .trim();
    if imported.is_empty() {
        local_name.to_string()
    } else {
        imported.to_string()
    }
}

fn wrap_for_sandbox(js: &str) -> Result<String, DslError> {
    let allocator = Allocator::default();
    let parser_ret = Parser::new(&allocator, js, SourceType::mjs()).parse();
    if !parser_ret.diagnostics.is_empty() {
        let msgs: Vec<String> = parser_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect();
        return Err(DslError::ParseError(msgs.join("; ")));
    }

    let module_record = &parser_ret.module_record;
    if !module_record.dynamic_imports.is_empty() {
        return Err(DslError::SandboxError(
            "dynamic import() is not permitted in pipeline".to_string(),
        ));
    }
    if !module_record.import_metas.is_empty() {
        return Err(DslError::SandboxError(
            "import.meta is not permitted in pipeline".to_string(),
        ));
    }
    if !module_record.star_export_entries.is_empty()
        || !module_record.indirect_export_entries.is_empty()
    {
        return Err(DslError::SandboxError(
            "re-exports are not permitted in pipeline".to_string(),
        ));
    }
    for specifier in module_record.requested_modules.keys() {
        if specifier.as_str() != "@sumex/sdk" {
            return Err(DslError::SandboxError(format!(
                "unsupported module import '{}'; only '@sumex/sdk' is allowed",
                specifier.as_str()
            )));
        }
    }

    let comment_spans: Vec<(usize, usize)> = parser_ret
        .program
        .comments
        .iter()
        .map(|c| (c.span.start as usize, c.span.end as usize))
        .collect();

    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for stmt in &parser_ret.program.body {
        if !stmt.is_module_declaration() {
            continue;
        }
        let mdecl = stmt.to_module_declaration();
        let stmt_span = stmt.span();
        let stmt_start = stmt_span.start as usize;
        let stmt_end = stmt_span.end as usize;

        if mdecl.is_import() {
            if mdecl.source().and_then(|s| s.value.as_str()) != Some("@sumex/sdk") {
                return Err(DslError::SandboxError(
                    "unsupported module import; only '@sumex/sdk' is allowed".to_string(),
                ));
            }
            let mut bindings = Vec::new();
            for entry in module_record
                .import_entries
                .iter()
                .filter(|e| e.statement_span == stmt_span && !e.is_type)
            {
                let local = entry.local_name.name.as_str();
                if entry.import_name.is_namespace_object() || entry.import_name.is_default() {
                    bindings.push(format!("const {local} = __SUMEX_SDK__;"));
                } else {
                    let imported = resolve_named_import_key(
                        js,
                        stmt_start,
                        entry.local_name.span.start as usize,
                        local,
                        &comment_spans,
                    );
                    if imported == "default" {
                        bindings.push(format!("const {local} = __SUMEX_SDK__;"));
                    } else {
                        let key_json = serde_json::to_string(&imported)
                            .map_err(|e| DslError::TransformError(e.to_string()))?;
                        bindings.push(format!("const {local} = __SUMEX_SDK__[{key_json}];"));
                    }
                }
            }
            edits.push((stmt_start, stmt_end, bindings.join(" ")));
            continue;
        }

        if mdecl.is_default_export() {
            let Some(entry) = module_record
                .local_export_entries
                .iter()
                .find(|e| e.statement_span == stmt_span && e.export_name.is_default())
            else {
                return Err(DslError::TransformError(
                    "unable to locate default export declaration".to_string(),
                ));
            };
            let decl_start = entry.span.start as usize;
            let decl_end = entry.span.end as usize;
            edits.push((
                stmt_start,
                decl_start,
                "const __SUMEX_EXPORT__ = ".to_string(),
            ));
            if !js.get(decl_end..stmt_end).unwrap_or_default().contains(';') {
                edits.push((stmt_end, stmt_end, ";".to_string()));
            }
            continue;
        }

        if mdecl.is_export() {
            if mdecl.source().is_some() {
                return Err(DslError::SandboxError(
                    "re-exports are not permitted in pipeline".to_string(),
                ));
            }
            let after_export =
                skip_ws_and_comments(js, &comment_spans, stmt_start + "export".len());
            if js.as_bytes().get(after_export) == Some(&b'{') {
                edits.push((stmt_start, stmt_end, String::new()));
            } else {
                edits.push((stmt_start, after_export, String::new()));
            }
        }
    }

    edits.sort_by_key(|e| (e.0, e.1));
    let mut body = js.to_string();
    for (start, end, replacement) in edits.into_iter().rev() {
        body.replace_range(start..end, &replacement);
    }

    Ok(format!(
        "{SDK_PRELUDE}\n(function() {{\n{body}\nreturn JSON.stringify(__SUMEX_EXPORT__);\n}})()"
    ))
}

fn format_quickjs_exception(ctx: &rquickjs::Ctx<'_>) -> String {
    let exc = ctx.catch();
    if let Some(obj) = exc.as_object()
        && let Some(ex) = Exception::from_object(obj.clone())
    {
        let name = obj
            .get::<_, Option<String>>("name")
            .ok()
            .flatten()
            .unwrap_or_else(|| "Error".to_string());
        let msg = ex.message().unwrap_or_default();
        let stack = ex.stack().unwrap_or_default();
        if stack.trim().is_empty() {
            return format!("{name}: {msg}");
        }
        return format!("{name}: {msg}\n{stack}");
    }
    if let Ok(Coerced(text)) = exc.get::<Coerced<String>>() {
        return text;
    }
    format!("{exc:?}")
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
                let _ = ctx.catch();
                DslError::SandboxError(format!("execution timed out after {:?}", timeout))
            } else if matches!(e, rquickjs::Error::Exception) {
                DslError::SandboxError(format_quickjs_exception(&ctx))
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

    #[test]
    fn date_is_deterministic_across_call_forms_while_preserving_explicit_timestamps() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";

            const dCall: string = Date();
            const dZero: number = new Date().getTime();
            const dNow: number = Date.now();
            const dExplicit: number = new Date(1700000000000).getTime();
            const dIso: string = new Date("2025-01-02T03:04:05.000Z").toISOString();
            const isDateInstance: boolean = new Date() instanceof Date;

            if (!isDateInstance) {
                throw new Error("new Date() must be instanceof Date");
            }
            if (dZero !== 0 || dNow !== 0) {
                throw new Error(`expected epoch 0, got dZero=${dZero}, dNow=${dNow}`);
            }
            if (Date.parse(dCall) !== 0) {
                throw new Error(`expected Date() to represent epoch 0, got ${dCall}`);
            }

            export default definePipeline({
                name: `${dZero}:${dNow}:${dExplicit}:${dIso}:${dCall}`,
                steps: [step("ok", { command: ["echo", "ok"] })],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).expect("deterministic Date checks should pass");
        assert!(
            dag.name
                .starts_with("0:0:1700000000000:2025-01-02T03:04:05.000Z:")
        );
    }

    #[test]
    fn ast_esm_rewriting_handles_comments_aliases_namespaces_exports_and_templates() {
        let ts = r#"
            import * as ns from "@sumex/sdk"; // trailing comment on namespace import
            import { step as s, evalStep as es } from "@sumex/sdk"; /* block comment */

            export const sharedCmd: string[] = ["cargo", "test"];
            export function makeHelper(id: string) {
                return s(id, { command: sharedCmd });
            }
            const note = `
            import { evil } from "node:fs";
            export default { name: "template-fake", steps: [] };
            `;
            /*
            export default { name: "block-comment-fake", steps: [] };
            */
            const decoy = "not exported";
            export { decoy };

            export default ns.definePipeline({
                name: "ast-esm",
                steps: [makeHelper("unit")],
                evals: [
                    es("review", {
                        depends_on: ["unit"],
                        rubric: note,
                    }),
                ],
            });
        "#;

        let dag = evaluate_pipeline_ts(ts).expect("AST ESM transform should succeed");
        assert_eq!(dag.name, "ast-esm");
        assert_eq!(dag.steps.len(), 1);
        assert_eq!(dag.steps[0].id, "unit");
        assert_eq!(dag.steps[0].command, vec!["cargo", "test"]);
        assert_eq!(dag.evals.len(), 1);
        assert!(dag.evals[0].rubric.contains("export default"));

        // Direct JS test to guarantee `wrap_for_sandbox` itself handles trailing comments
        // and template literals even without `Codegen` normalization.
        let raw_js = concat!(
            "import { step as s } from \"@sumex/sdk\"; // trailing comment\n",
            "export const cmd = [\"echo\", \"hi\"];\n",
            "const tmpl = `\nexport default { bogus: true };\n`;\n",
            "/* export default { bogus2: true }; */\n",
            "export default definePipeline({ name: \"raw-js\", steps: [s(\"ok\", { command: cmd })] });\n",
        );
        let wrapped = wrap_for_sandbox(raw_js).expect("wrap_for_sandbox should succeed");
        let out = eval_in_sandbox(&wrapped, Duration::from_millis(200))
            .expect("wrapped JS should execute");
        let parsed: DagSpec = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed.name, "raw-js");
        assert_eq!(parsed.steps[0].id, "ok");
    }

    #[test]
    fn rejects_non_sdk_imports_and_dynamic_imports() {
        let non_sdk = r#"
            import { readFileSync } from "node:fs";
            export default { name: "bad", steps: [] };
        "#;
        assert!(evaluate_pipeline_ts(non_sdk).is_err());

        let dyn_import = r#"
            const mod = import("./secret");
            export default { name: "bad", steps: [] };
        "#;
        assert!(evaluate_pipeline_ts(dyn_import).is_err());
    }

    #[test]
    fn surfaces_real_js_exception_messages_instead_of_generic_wrapper() {
        let ts_ref_err = r#"
            import { definePipeline } from "@sumex/sdk";
            const x = missingIdentifier + 1;
            export default definePipeline({ name: String(x), steps: [] });
        "#;
        let err = evaluate_pipeline_ts(ts_ref_err).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("missingIdentifier") && !msg.contains("Exception generated by"),
            "expected real JS exception message, got: {msg}"
        );

        let ts_thrown = r#"
            throw new Error("custom pipeline failure");
        "#;
        let err2 = evaluate_pipeline_ts(ts_thrown).unwrap_err();
        let msg2 = err2.to_string();
        assert!(
            msg2.contains("custom pipeline failure"),
            "expected thrown message, got: {msg2}"
        );
    }

    #[test]
    fn explicit_id_and_schema_version_cannot_be_overwritten_by_config_spread() {
        let ts = r#"
            import { definePipeline, step, evalStep } from "@sumex/sdk";

            const baseStep = step("base", { command: ["echo", "base"] });
            const baseEval = evalStep("base-eval", {
                depends_on: ["derived"],
                rubric: "Check quality",
            });
            const basePipe = { schema_version: "9.9", name: "override-attempt", steps: [] } as any;

            export default definePipeline({
                ...basePipe,
                name: "spread-safe",
                steps: [
                    step("derived", { ...baseStep, command: ["echo", "derived"] }),
                ],
                evals: [
                    evalStep("derived-eval", { ...baseEval }),
                ],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).expect("spread pipeline should evaluate");
        assert_eq!(dag.schema_version, "1.0");
        assert_eq!(dag.steps[0].id, "derived");
        assert_eq!(dag.evals[0].id, "derived-eval");
    }

    #[test]
    fn evaluates_repo_sumex_pipeline_and_parses_typescript_sdk() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let pipeline_ts = std::fs::read_to_string(manifest_dir.join("../../.sumex/pipeline.ts"))
            .expect("read repo .sumex/pipeline.ts");
        let dag = evaluate_pipeline_ts(&pipeline_ts)
            .expect("repo .sumex/pipeline.ts should transpile, evaluate, and validate");
        assert_eq!(dag.name, "sumex-self-ci");
        assert!(!dag.steps.is_empty());

        let sdk_ts =
            std::fs::read_to_string(manifest_dir.join("../../sdks/typescript/src/index.ts"))
                .expect("read sdks/typescript/src/index.ts");
        let sdk_js = transpile_ts_to_js(&sdk_ts)
            .expect("sdks/typescript/src/index.ts should transpile cleanly with oxc");
        assert!(sdk_js.contains("definePipeline"));

        // Verify the transpiled `@sumex/sdk` TypeScript implementation itself prevents
        // spread overrides when evaluated in QuickJS.
        let sdk_check = format!(
            "{sdk_js}\nconst __b = step(\"old\", {{ command: [\"echo\", \"1\"] }});\n\
             const __d = step(\"new\", {{ ...__b, command: [\"echo\", \"2\"] }});\n\
             const __e = evalStep(\"e-new\", {{ ...evalStep(\"e-old\", {{ depends_on: [\"new\"], rubric: \"r\" }}) }});\n\
             export default definePipeline({{ schema_version: \"9.9\", name: \"sdk-check\", steps: parallel([__d]), evals: [__e] }});\n"
        );
        let wrapped = wrap_for_sandbox(&sdk_check).expect("SDK + check should wrap");
        let json_out = eval_in_sandbox(&wrapped, Duration::from_millis(200))
            .expect("SDK + check should evaluate");
        let sdk_dag: DagSpec = serde_json::from_str(&json_out).unwrap();
        assert_eq!(sdk_dag.schema_version, "1.0");
        assert_eq!(sdk_dag.steps[0].id, "new");
        assert_eq!(sdk_dag.evals[0].id, "e-new");
    }

    #[test]
    fn date_two_arg_constructor_and_string_throw_and_reexport_rejection() {
        let ts = r#"
            import "@sumex/sdk";
            import sdk, { evalStep as es } from "@sumex/sdk";
            const utcMillis = new Date(2025, 0, 2, 3, 4, 5).toISOString();
            if (utcMillis !== "2025-01-02T03:04:05.000Z") {
                throw "unexpected UTC date: " + utcMillis;
            }
            export default sdk.definePipeline({
                name: utcMillis,
                steps: [sdk.step("s1", { command: ["echo", "ok"] })],
                evals: [es("e1", { depends_on: ["s1"], rubric: "ok" })],
            });
        "#;
        let dag =
            evaluate_pipeline_ts(ts).expect("default + named import and Date UTC should pass");
        assert_eq!(dag.name, "2025-01-02T03:04:05.000Z");

        let throw_str = r#"throw "direct string failure";"#;
        let err = evaluate_pipeline_ts(throw_str).unwrap_err();
        assert!(err.to_string().contains("direct string failure"));

        let reexport = r#"export * from "@sumex/sdk";"#;
        assert!(evaluate_pipeline_ts(reexport).is_err());

        let import_meta = r#"
            const u = import.meta.url;
            export default { name: u, steps: [] };
        "#;
        assert!(evaluate_pipeline_ts(import_meta).is_err());
    }

    #[test]
    fn issue_73_parses_multi_command_and_static_env_and_rejects_invalid_configs() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";

            export default definePipeline({
                name: "multi-env-ci",
                steps: [
                    step("checks", {
                        commands: [
                            ["cargo", "fmt", "--all", "--", "--check"],
                            ["cargo", "test", "--lib"],
                        ],
                        env: {
                            RUST_BACKTRACE: "1",
                            CARGO_TERM_COLOR: "always",
                        },
                    }),
                    step("legacy", {
                        depends_on: ["checks"],
                        command: ["echo", "done"],
                    }),
                ],
            });
        "#;

        let dag =
            evaluate_pipeline_ts(ts).expect("multi-command & static env pipeline should pass");
        assert_eq!(dag.steps.len(), 2);
        assert!(dag.steps[0].command.is_empty());
        assert_eq!(
            dag.steps[0].commands,
            vec![
                vec!["cargo", "fmt", "--all", "--", "--check"],
                vec!["cargo", "test", "--lib"],
            ]
        );
        assert_eq!(
            dag.steps[0].env.get("RUST_BACKTRACE").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            dag.steps[0].env.get("CARGO_TERM_COLOR").map(String::as_str),
            Some("always")
        );
        assert!(dag.steps[1].commands.is_empty());
        assert!(dag.steps[1].env.is_empty());
        assert_eq!(dag.steps[1].command, vec!["echo", "done"]);

        for invalid_ts in [
            // Both command and commands set
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", { command: ["true"], commands: [["false"]] })],
                });
            "#,
            // Neither command nor commands set
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", {})],
                });
            "#,
            // Empty inner subcommand
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", { commands: [["true"], []] })],
                });
            "#,
            // Blank argv[0] in commands
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", { commands: [["   "]] })],
                });
            "#,
            // Invalid env key containing '='
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", { command: ["true"], env: { "A=B": "1" } })],
                });
            "#,
            // Non-string env value
            r#"
                import { definePipeline, step } from "@sumex/sdk";
                export default definePipeline({
                    name: "bad",
                    steps: [step("s", { command: ["true"], env: { PORT: 8080 as any } })],
                });
            "#,
        ] {
            assert!(
                evaluate_pipeline_ts(invalid_ts).is_err(),
                "expected DSL rejection for: {invalid_ts}"
            );
        }
    }

    #[test]
    fn issue_164_locks_date_constructor_stubs_performance_and_rejects_lone_surrogate_imports() {
        let ts = r#"
            import { definePipeline, step } from "@sumex/sdk";

            const ctorNow = (new Date()).constructor.now();
            const DateCtor = (new Date()).constructor;
            const ctorInst = new DateCtor().getTime();
            const protoCtorMatch = Date.prototype.constructor === Date;
            const perfNow = performance.now();
            const perfOrigin = performance.timeOrigin;
            const perfFrozen = Object.isFrozen(performance);
            try {
                (performance as any).now = () => 999;
                (globalThis as any).performance = { now: () => 999, timeOrigin: 999 };
            } catch (_) {}
            const perfStillZero = performance.now() === 0 && performance.timeOrigin === 0;
            if (ctorNow !== 0 || ctorInst !== 0 || !protoCtorMatch) {
                throw new Error(`non-deterministic Date constructor: ${ctorNow}:${ctorInst}:${protoCtorMatch}`);
            }
            if (perfNow !== 0 || perfOrigin !== 0 || !perfFrozen || !perfStillZero) {
                throw new Error(`non-deterministic performance: now=${perfNow}, origin=${perfOrigin}`);
            }
            export default definePipeline({
                name: `${ctorNow}:${ctorInst}:${perfNow}:${perfOrigin}`,
                steps: [step("ok", { command: ["echo", "ok"] })],
            });
        "#;
        let dag = evaluate_pipeline_ts(ts).expect("locked Date ctor & performance should pass");
        assert_eq!(dag.name, "0:0:0:0");

        for surrogate_import in [
            "import \"\\uD800\";\nexport default { name: \"bad\", steps: [] };\n",
            "import { step } from \"\\uD800\";\nexport default { name: \"bad\", steps: [step(\"s\", { command: [\"true\"] })] };\n",
            "import sdk from \"\\uDC00\";\nexport default sdk.definePipeline({ name: \"bad\", steps: [] });\n",
        ] {
            let err_js = wrap_for_sandbox(surrogate_import).unwrap_err();
            assert!(
                matches!(err_js, DslError::SandboxError(_)),
                "expected SandboxError for surrogate JS import, got: {err_js:?}"
            );
            if !surrogate_import.starts_with("import \"") {
                let err_ts = evaluate_pipeline_ts(surrogate_import).unwrap_err();
                assert!(
                    matches!(err_ts, DslError::SandboxError(_)),
                    "expected SandboxError for surrogate TS import, got: {err_ts:?}"
                );
            }
        }
    }
}
