// SPDX-License-Identifier: Apache-2.0

use crate::engine::{PatchSubmission, SumexEngine};
use serde_json::{Value, json};
use sumex_core::{FileDelta, FileDeltaOp};

pub(super) enum ToolDispatchError {
    InvalidParams(String),
    Overloaded(String),
    Execution(String),
}

pub(super) fn optional_str_arg<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ToolDispatchError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| ToolDispatchError::InvalidParams(format!("{key} must be a string"))),
    }
}

pub(super) async fn dispatch_tool(
    engine: &SumexEngine,
    name: &str,
    args: Value,
) -> Result<Value, ToolDispatchError> {
    let args_obj = args
        .as_object()
        .ok_or_else(|| ToolDispatchError::InvalidParams("arguments must be an object".into()))?;

    match name {
        "submit_patch" => {
            let repo_id = args_obj
                .get("repo_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ToolDispatchError::InvalidParams("missing required field: repo_id".into())
                })?
                .to_string();
            let base_commit = optional_str_arg(args_obj, "base_commit")?
                .unwrap_or("HEAD")
                .to_string();
            let unified_diff = optional_str_arg(args_obj, "unified_diff")?
                .unwrap_or("")
                .to_string();

            let mut extra_files = Vec::new();
            match args_obj.get("extra_files") {
                None | Some(Value::Null) => {}
                Some(Value::Array(arr)) => {
                    for item in arr {
                        let item_obj = item.as_object().ok_or_else(|| {
                            ToolDispatchError::InvalidParams(
                                "extra_files items must be objects".into(),
                            )
                        })?;
                        let path = item_obj
                            .get("path")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                ToolDispatchError::InvalidParams(
                                    "extra_files item missing string path".into(),
                                )
                            })?
                            .to_string();
                        let op = match item_obj.get("op").and_then(|v| v.as_str()) {
                            Some("upsert") => FileDeltaOp::Upsert,
                            Some("delete") => FileDeltaOp::Delete,
                            other => {
                                return Err(ToolDispatchError::InvalidParams(format!(
                                    "invalid extra_files[].op {other:?} for '{path}' (expected \"upsert\" or \"delete\")"
                                )));
                            }
                        };
                        let content = optional_str_arg(item_obj, "content_utf8")?
                            .unwrap_or("")
                            .as_bytes()
                            .to_vec();
                        let mode = match item_obj.get("mode") {
                            None | Some(Value::Null) => None,
                            Some(v) => {
                                let raw = v
                                    .as_u64()
                                    .and_then(|n| u32::try_from(n).ok())
                                    .ok_or_else(|| {
                                        ToolDispatchError::InvalidParams(format!(
                                            "invalid extra_files[].mode for '{path}' (expected non-negative u32 integer)"
                                        ))
                                    })?;
                                (raw != 0).then_some(raw)
                            }
                        };
                        extra_files.push(FileDelta {
                            path,
                            op,
                            content,
                            mode,
                        });
                    }
                }
                Some(_) => {
                    return Err(ToolDispatchError::InvalidParams(
                        "extra_files must be an array".into(),
                    ));
                }
            }

            let target_steps = match args_obj.get("target_steps") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => arr
                    .iter()
                    .map(|v| {
                        v.as_str().map(String::from).ok_or_else(|| {
                            ToolDispatchError::InvalidParams(
                                "target_steps items must be strings".into(),
                            )
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                Some(_) => {
                    return Err(ToolDispatchError::InvalidParams(
                        "target_steps must be an array of strings".into(),
                    ));
                }
            };

            let actor_obj = match args_obj.get("actor") {
                None | Some(Value::Null) => None,
                Some(v) if v.is_object() => Some(v),
                Some(_) => {
                    return Err(ToolDispatchError::InvalidParams(
                        "actor must be an object".into(),
                    ));
                }
            };
            let actor = sumex_policy::AuditActor {
                kind: "AGENT".into(),
                identity: actor_obj
                    .and_then(|a| a.get("agent_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("mcp-agent")
                    .to_string(),
                model_name: actor_obj
                    .and_then(|a| a.get("model"))
                    .and_then(|v| v.as_str())
                    .map(String::from),
                model_version: None,
                session_id: actor_obj
                    .and_then(|a| a.get("session_id"))
                    .and_then(|v| v.as_str())
                    .map(String::from),
                origin_ref: actor_obj
                    .and_then(|a| a.get("origin_ref"))
                    .and_then(|v| v.as_str())
                    .map(String::from),
            };
            let speculative_queue = match args_obj.get("speculative_queue") {
                None | Some(Value::Null) => false,
                Some(v) => v.as_bool().ok_or_else(|| {
                    ToolDispatchError::InvalidParams("speculative_queue must be a boolean".into())
                })?,
            };
            let stage_arg = optional_str_arg(args_obj, "stage")?;
            let stages = crate::engine::parse_stage_filter(stage_arg)
                .map_err(ToolDispatchError::InvalidParams)?;

            let res = engine
                .execute_patch(PatchSubmission {
                    repo_id,
                    base_commit,
                    unified_diff,
                    extra_files,
                    actor,
                    target_steps,
                    stages,
                    speculative_queue,
                    preapplied_diff: false,
                })
                .await
                .map_err(|e| {
                    if crate::engine::is_overloaded_error(&e) {
                        ToolDispatchError::Overloaded(e.to_string())
                    } else {
                        ToolDispatchError::Execution(engine.redact_str(&e.to_string()))
                    }
                })?;

            let mut payload = json!({
                "run_id": res.run_id,
                "state": res.state,
                "virtual_tree_hash": res.virtual_tree_hash,
                "patch_to_feedback_ms": res.patch_to_feedback_ms,
                "policy": res.policy,
                "steps": res.steps,
                "provenance_cas_hash": res.provenance_cas_hash,
                "diagnostics_available": !res.diagnostics.is_empty(),
                "inline_diagnostics": res.diagnostics,
            });
            insert_optional_provenance_and_evals(
                &mut payload,
                res.provenance_bundle_cas_hash.as_deref(),
                &res.eval_verdicts,
            );
            Ok(payload)
        }
        "get_run_status" => {
            let run_id = args_obj
                .get("run_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ToolDispatchError::InvalidParams("missing required field: run_id".into())
                })?;
            let run = engine
                .get_run(run_id)
                .await
                .map_err(|e| ToolDispatchError::Execution(engine.redact_str(&e.to_string())))?
                .ok_or_else(|| ToolDispatchError::Execution(format!("run '{run_id}' not found")))?;
            let mut payload = json!({
                "run_id": run.run_id,
                "state": run.state,
                "patch_to_feedback_ms": run.patch_to_feedback_ms,
                "policy": run.policy,
                "steps": run.steps,
                "provenance_cas_hash": run.provenance_cas_hash,
                "diagnostics_available": !run.diagnostics.is_empty(),
            });
            insert_optional_provenance_and_evals(
                &mut payload,
                run.provenance_bundle_cas_hash.as_deref(),
                &run.eval_verdicts,
            );
            Ok(payload)
        }
        "get_distilled_diagnostics" => {
            let run_id = args_obj
                .get("run_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ToolDispatchError::InvalidParams("missing required field: run_id".into())
                })?;
            let step_filter = optional_str_arg(args_obj, "step_id")?;
            let max_diagnostics: usize = match args_obj.get("max_diagnostics") {
                None | Some(Value::Null) => 10,
                Some(v) => {
                    let raw = v.as_u64().ok_or_else(|| {
                        ToolDispatchError::InvalidParams(
                            "max_diagnostics must be a non-negative integer".into(),
                        )
                    })?;
                    usize::try_from(raw).unwrap_or(usize::MAX)
                }
            };
            let max_tokens: Option<usize> = match args_obj.get("max_tokens") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let raw = v.as_u64().ok_or_else(|| {
                        ToolDispatchError::InvalidParams(
                            "max_tokens must be a non-negative integer".into(),
                        )
                    })?;
                    Some(usize::try_from(raw).unwrap_or(usize::MAX))
                }
            };
            let run = engine
                .get_run(run_id)
                .await
                .map_err(|e| ToolDispatchError::Execution(engine.redact_str(&e.to_string())))?
                .ok_or_else(|| ToolDispatchError::Execution(format!("run '{run_id}' not found")))?;
            let mut diags = Vec::new();
            let mut remaining = max_diagnostics;
            for mut d in run
                .diagnostics
                .into_iter()
                .filter(|d| step_filter.map(|s| d.step_id == s).unwrap_or(true))
            {
                if remaining == 0 || diags.len() >= max_diagnostics {
                    break;
                }
                if d.diagnostics.len() > remaining {
                    d.truncated_count = d
                        .truncated_count
                        .saturating_add(d.diagnostics.len() - remaining);
                    d.diagnostics.truncate(remaining);
                }
                remaining = remaining.saturating_sub(d.diagnostics.len());
                diags.push(d);
            }
            if let Some(budget) = max_tokens {
                sumex_distill::apply_token_budget_to_reports(&mut diags, budget);
            }
            Ok(json!({ "run_id": run_id, "diagnostics": diags }))
        }
        "get_finops" => {
            let repo_id = optional_str_arg(args_obj, "repo_id")?
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let since_ms = match args_obj.get("since_ms") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let raw = v.as_i64().filter(|&n| n >= 0).ok_or_else(|| {
                        ToolDispatchError::InvalidParams(
                            "since_ms must be a non-negative integer".into(),
                        )
                    })?;
                    Some(raw)
                }
            };
            let summary = engine
                .finops_summary(repo_id, since_ms)
                .await
                .map_err(|e| ToolDispatchError::Execution(engine.redact_str(&e.to_string())))?;
            serde_json::to_value(&summary)
                .map_err(|e| ToolDispatchError::Execution(engine.redact_str(&e.to_string())))
        }
        other => Err(ToolDispatchError::InvalidParams(format!(
            "unknown MCP tool: {other}"
        ))),
    }
}

pub(super) fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "submit_patch",
            "description": "Submit a unified diff / patch over a base_commit for sub-second speculative CI validation and distilled diagnostics.",
            "inputSchema": {
                "type": "object",
                "required": ["repo_id", "base_commit", "unified_diff"],
                "properties": {
                    "repo_id": { "type": "string" },
                    "base_commit": { "type": "string" },
                    "unified_diff": { "type": "string" },
                    "extra_files": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["path", "op"],
                            "properties": {
                                "path": { "type": "string" },
                                "op": { "type": "string", "enum": ["upsert", "delete"] },
                                "content_utf8": { "type": "string" },
                                "mode": {
                                    "type": "integer",
                                    "minimum": 0,
                                    "description": "Optional Unix file mode (e.g. 0o100755 / 33261 for executable scripts)"
                                }
                            }
                        }
                    },
                    "actor": {
                        "type": "object",
                        "description": "Agent actor metadata recorded in AuditLog and SLSA provenance",
                        "properties": {
                            "agent_id": { "type": "string" },
                            "model": { "type": "string" },
                            "session_id": { "type": "string" },
                            "origin_ref": { "type": "string" }
                        }
                    },
                    "speculative_queue": {
                        "type": "boolean",
                        "default": false,
                        "description": "Enqueue patch into the OCC SpeculativeMergeQueue"
                    },
                    "target_steps": { "type": "array", "items": { "type": "string" } },
                    "stage": {
                        "type": "string",
                        "description": "Stage filter: pre_pr (default), post_merge (alias: post_pr), release, scheduled, eval, comma-separated list, or all/*"
                    }
                }
            }
        },
        {
            "name": "get_run_status",
            "description": "Fetch the current execution status, cache hit telemetry, and policy decision for a run.",
            "inputSchema": {
                "type": "object",
                "required": ["run_id"],
                "properties": {
                    "run_id": { "type": "string" }
                }
            }
        },
        {
            "name": "get_distilled_diagnostics",
            "description": "Retrieve token-optimized structured JSON diagnostics with code context for failed steps.",
            "inputSchema": {
                "type": "object",
                "required": ["run_id"],
                "properties": {
                    "run_id": { "type": "string" },
                    "step_id": { "type": "string" },
                    "max_diagnostics": { "type": "integer", "minimum": 0, "default": 10 },
                    "max_tokens": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional approximate token budget (4 bytes/token) for returned diagnostics"
                    }
                }
            }
        },
        {
            "name": "get_finops",
            "description": "Retrieve persistent Agentic FinOps metrics including session convergence loops, abandonment rate, tokens saved, compute vCPU-ms, and per-repo/per-model rollups.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_id": { "type": "string" },
                    "since_ms": { "type": "integer", "minimum": 0 }
                }
            }
        }
    ])
}

fn insert_optional_provenance_and_evals(
    payload: &mut Value,
    provenance_bundle_cas_hash: Option<&str>,
    eval_verdicts: &[sumex_distill::EvalVerdict],
) {
    if let Some(obj) = payload.as_object_mut() {
        if let Some(bundle_hash) = provenance_bundle_cas_hash {
            obj.insert(
                "provenance_bundle_cas_hash".to_string(),
                Value::String(bundle_hash.to_string()),
            );
        }
        if !eval_verdicts.is_empty()
            && let Ok(verdicts) = serde_json::to_value(eval_verdicts)
        {
            obj.insert("eval_verdicts".to_string(), verdicts);
        }
    }
}
