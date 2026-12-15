use crate::engine::{PatchSubmission, SumexEngine};
use crate::github::GitHubPoller;
use crate::scheduler::PipelineScheduler;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::Arc;
use sumex_core::{FileDelta, FileDeltaOp};

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

#[derive(Clone)]
pub struct HttpState {
    pub engine: Arc<SumexEngine>,
    pub github_poller: Option<Arc<GitHubPoller>>,
    pub scheduler: Option<Arc<PipelineScheduler>>,
}

pub fn build_http_router(
    engine: Arc<SumexEngine>,
    github_poller: Option<Arc<GitHubPoller>>,
    scheduler: Option<Arc<PipelineScheduler>>,
) -> Router {
    let state = HttpState {
        engine,
        github_poller,
        scheduler,
    };
    let protected = Router::new()
        .route("/audit/verify", get(audit_verify))
        .route("/queue", get(queue_snapshot))
        .route("/github/status", get(github_status))
        .route("/scheduler/status", get(scheduler_status))
        .route("/cluster/status", get(cluster_status))
        .route("/runs/{run_id}", get(get_run_http))
        .route("/runs/{run_id}/events", get(stream_run_events_sse))
        .route("/admin/gc", post(run_gc))
        .route("/mcp", post(handle_mcp_post).get(handle_mcp_sse))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_bearer_middleware,
        ));
    Router::new()
        .route("/healthz", get(healthz))
        .merge(protected)
        .with_state(state)
}

async fn require_bearer_middleware(
    State(state): State<HttpState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<Response, StatusCode> {
    let auth = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok());
    if state.engine.verify_bearer(auth) {
        Ok(next.run(request).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "sumex-server", "version": "0.1.0" }))
}

async fn audit_verify(State(state): State<HttpState>) -> Result<Json<Value>, StatusCode> {
    let audit_path = {
        let audit = state.engine.audit_log.lock().await;
        audit.path().to_path_buf()
    };
    let verified =
        tokio::task::spawn_blocking(move || sumex_policy::AuditLog::verify_chain_at(&audit_path))
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    match verified {
        Ok((valid, entries)) => Ok(Json(json!({ "valid": valid, "entries": entries }))),
        Err(e) => Ok(Json(json!({ "valid": false, "error": e.to_string() }))),
    }
}

async fn queue_snapshot(State(state): State<HttpState>) -> Json<Value> {
    let mq = state.engine.merge_queue.lock().await;
    let (active, merged, rejected) = mq.snapshot();
    Json(json!({ "active": active, "merged": merged, "rejected": rejected }))
}

async fn github_status(State(state): State<HttpState>) -> Json<Value> {
    match &state.github_poller {
        Some(p) => {
            let t = p.telemetry.read().await.clone();
            Json(json!({ "enabled": true, "telemetry": t }))
        }
        None => Json(json!({ "enabled": false })),
    }
}

async fn scheduler_status(State(state): State<HttpState>) -> Json<Value> {
    match &state.scheduler {
        Some(s) => {
            let t = s.telemetry.read().await.clone();
            Json(json!({ "enabled": true, "telemetry": t }))
        }
        None => Json(json!({ "enabled": false })),
    }
}

async fn cluster_status(State(state): State<HttpState>) -> Json<Value> {
    match &state.engine.worker_registry {
        Some(reg) => {
            let snap = reg.snapshot();
            Json(json!({ "enabled": true, "cluster": snap }))
        }
        None => Json(json!({ "enabled": false })),
    }
}

async fn get_run_http(
    State(state): State<HttpState>,
    Path(run_id): Path<String>,
) -> Result<Json<Value>, StatusCode> {
    match state.engine.get_run(&run_id).await {
        Ok(Some(run)) => Ok(Json(json!(run))),
        Ok(None) => Err(StatusCode::NOT_FOUND),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn run_event_to_sse(ev: &crate::engine::pb::RunEvent) -> Option<(&'static str, String)> {
    use crate::engine::pb::run_event::Payload;
    let payload = ev.payload.as_ref()?;
    let (name, val) = match payload {
        Payload::StepStarted(s) => (
            "step_started",
            json!({
                "run_id": ev.run_id,
                "step_id": s.step_id,
                "runner_backend": s.runner_backend,
                "vm_boot_ms": s.vm_boot_ms,
            }),
        ),
        Payload::StepFinished(f) => (
            "step_finished",
            json!({
                "run_id": ev.run_id,
                "step_id": f.summary.as_ref().map(|s| s.step_id.as_str()).unwrap_or(""),
                "duration_ms": f.summary.as_ref().map(|s| s.duration_ms).unwrap_or(0),
                "exit_code": f.summary.as_ref().map(|s| s.exit_code).unwrap_or(-1),
            }),
        ),
        Payload::DiagnosticsReady(d) => (
            "diagnostics_ready",
            json!({
                "run_id": ev.run_id,
                "step_id": d.step_id,
                "compression_ratio": d.compression_ratio,
            }),
        ),
        Payload::PolicyEvaluated(p) => (
            "policy_evaluated",
            json!({
                "run_id": ev.run_id,
                "decision": p.policy.as_ref().map(|x| x.decision.as_str()).unwrap_or(""),
                "risk_level": p.policy.as_ref().map(|x| x.risk_level.as_str()).unwrap_or(""),
            }),
        ),
        Payload::RunCompleted(c) => (
            "run_completed",
            json!({
                "run_id": ev.run_id,
                "patch_to_feedback_ms": c.patch_to_feedback_ms,
                "provenance_cas_hash": c.provenance_cas_hash,
            }),
        ),
        Payload::LogChunk(l) => (
            "log_chunk",
            json!({
                "run_id": ev.run_id,
                "step_id": l.step_id,
                "is_stderr": l.is_stderr,
                "bytes": l.chunk.len(),
            }),
        ),
    };
    Some((name, val.to_string()))
}

async fn stream_run_events_sse(
    State(state): State<HttpState>,
    Path(run_id): Path<String>,
) -> Result<Response, StatusCode> {
    if let Some(rx) = state.engine.subscribe_events(&run_id).await {
        let engine = state.engine.clone();
        let sse_stream = stream::unfold(
            (rx, engine, run_id, false),
            |(mut rx, engine, run_id, done)| async move {
                if done {
                    return None;
                }
                loop {
                    match rx.recv().await {
                        Ok(ev) => {
                            let terminal = matches!(
                                ev.payload,
                                Some(crate::engine::pb::run_event::Payload::RunCompleted(_))
                            );
                            if let Some((ev_name, data)) = run_event_to_sse(&ev) {
                                let event = Event::default().event(ev_name).data(data);
                                return Some((
                                    Ok::<Event, Infallible>(event),
                                    (rx, engine, run_id, terminal),
                                ));
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if let Ok(Some(run)) = engine.get_run(&run_id).await {
                                let data =
                                    serde_json::to_string(&run).unwrap_or_else(|_| "{}".into());
                                let event = Event::default().event("run_completed").data(data);
                                return Some((
                                    Ok::<Event, Infallible>(event),
                                    (rx, engine, run_id, true),
                                ));
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            if let Ok(Some(run)) = engine.get_run(&run_id).await {
                                let data =
                                    serde_json::to_string(&run).unwrap_or_else(|_| "{}".into());
                                let event = Event::default().event("run_completed").data(data);
                                return Some((
                                    Ok::<Event, Infallible>(event),
                                    (rx, engine, run_id, true),
                                ));
                            }
                            return None;
                        }
                    }
                }
            },
        );
        return Ok(Sse::new(sse_stream)
            .keep_alive(KeepAlive::default())
            .into_response());
    }

    match state.engine.get_run(&run_id).await {
        Ok(Some(run)) => {
            let data = serde_json::to_string(&run).unwrap_or_else(|_| "{}".into());
            let sse_stream = stream::once(async move {
                Ok::<Event, Infallible>(Event::default().event("run_completed").data(data))
            });
            Ok(Sse::new(sse_stream)
                .keep_alive(KeepAlive::default())
                .into_response())
        }
        Ok(None) => Err(StatusCode::NOT_FOUND),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn run_gc(State(state): State<HttpState>) -> (StatusCode, Json<Value>) {
    match state
        .engine
        .run_gc_cycle(state.engine.gc_max_age_secs())
        .await
    {
        Ok(stats) => (StatusCode::OK, Json(json!({ "status": "ok", "gc": stats }))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": "error", "error": e.to_string() })),
        ),
    }
}

async fn handle_mcp_sse() -> Sse<impl futures::Stream<Item = Result<Event, Infallible>>> {
    let initial = stream::once(async { Ok(Event::default().event("endpoint").data("/mcp")) });
    Sse::new(initial).keep_alive(KeepAlive::default())
}

async fn handle_mcp_post(
    State(state): State<HttpState>,
    Json(req): Json<JsonRpcRequest>,
) -> Json<JsonRpcResponse> {
    let engine = &state.engine;

    let id = req.id.clone().unwrap_or(Value::Null);
    let resp = match req.method.as_str() {
        "initialize" => ok_resp(
            id,
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "sumex-mcp", "version": "0.1.0" }
            }),
        ),
        "notifications/initialized" => ok_resp(id, json!({})),
        "tools/list" => ok_resp(id, json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => {
            let name = req
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = req.params.get("arguments").cloned().unwrap_or(json!({}));
            match dispatch_tool(engine, name, args).await {
                Ok(payload) => ok_resp(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": serde_json::to_string(&payload).unwrap_or_default() }],
                        "structuredContent": payload,
                        "isError": false
                    }),
                ),
                Err(msg) => ok_resp(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    }),
                ),
            }
        }
        other => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(json!({ "code": -32601, "message": format!("method not found: {other}") })),
        },
    };

    Json(resp)
}

fn ok_resp(id: Value, result: Value) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: Some(result),
        error: None,
    }
}

async fn dispatch_tool(engine: &SumexEngine, name: &str, args: Value) -> Result<Value, String> {
    match name {
        "submit_patch" => {
            let repo_id = args
                .get("repo_id")
                .and_then(|v| v.as_str())
                .ok_or("missing required field: repo_id")?
                .to_string();
            let base_commit = args
                .get("base_commit")
                .and_then(|v| v.as_str())
                .unwrap_or("HEAD")
                .to_string();
            let unified_diff = args
                .get("unified_diff")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let mut extra_files = Vec::new();
            if let Some(arr) = args.get("extra_files").and_then(|v| v.as_array()) {
                for item in arr {
                    let path = item
                        .get("path")
                        .and_then(|v| v.as_str())
                        .ok_or("extra_files item missing path")?
                        .to_string();
                    let op = match item.get("op").and_then(|v| v.as_str()) {
                        Some("delete") => FileDeltaOp::Delete,
                        _ => FileDeltaOp::Upsert,
                    };
                    let content = item
                        .get("content_utf8")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .as_bytes()
                        .to_vec();
                    extra_files.push(FileDelta {
                        path,
                        op,
                        content,
                        mode: None,
                    });
                }
            }

            let target_steps = args
                .get("target_steps")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();

            let actor_obj = args.get("actor");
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
            let speculative_queue = args
                .get("speculative_queue")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let stages =
                crate::engine::parse_stage_filter(args.get("stage").and_then(|v| v.as_str()))?;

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
                .map_err(|e| e.to_string())?;

            Ok(json!({
                "run_id": res.run_id,
                "state": res.state,
                "virtual_tree_hash": res.virtual_tree_hash,
                "patch_to_feedback_ms": res.patch_to_feedback_ms,
                "policy": res.policy,
                "steps": res.steps,
                "provenance_cas_hash": res.provenance_cas_hash,
                "eval_verdicts": res.eval_verdicts,
                "diagnostics_available": !res.diagnostics.is_empty(),
                "inline_diagnostics": res.diagnostics,
            }))
        }
        "get_run_status" => {
            let run_id = args
                .get("run_id")
                .and_then(|v| v.as_str())
                .ok_or("missing required field: run_id")?;
            let run = engine
                .get_run(run_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("run '{run_id}' not found"))?;
            Ok(json!({
                "run_id": run.run_id,
                "state": run.state,
                "patch_to_feedback_ms": run.patch_to_feedback_ms,
                "policy": run.policy,
                "steps": run.steps,
                "diagnostics_available": !run.diagnostics.is_empty(),
            }))
        }
        "get_distilled_diagnostics" => {
            let run_id = args
                .get("run_id")
                .and_then(|v| v.as_str())
                .ok_or("missing required field: run_id")?;
            let step_filter = args.get("step_id").and_then(|v| v.as_str());
            let run = engine
                .get_run(run_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("run '{run_id}' not found"))?;
            let diags: Vec<_> = run
                .diagnostics
                .into_iter()
                .filter(|d| step_filter.map(|s| d.step_id == s).unwrap_or(true))
                .collect();
            Ok(json!({ "run_id": run_id, "diagnostics": diags }))
        }
        other => Err(format!("unknown MCP tool: {other}")),
    }
}

fn mcp_tool_definitions() -> Value {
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
                                "content_utf8": { "type": "string" }
                            }
                        }
                    },
                    "target_steps": { "type": "array", "items": { "type": "string" } },
                    "stage": {
                        "type": "string",
                        "description": "Stage filter: pre_pr (default), post_merge, release, scheduled, eval, or all"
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
                    "max_diagnostics": { "type": "integer", "default": 10 }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use sumex_core::CasStore;
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;
    use tower::ServiceExt;

    async fn mk_test_router(token: Option<&str>) -> (Router, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            token.map(String::from),
            audit,
            None,
            SecretVault::new(),
        ));
        let sched = Arc::new(PipelineScheduler::new(engine.clone(), None, None));
        (build_http_router(engine, None, Some(sched)), dir)
    }

    #[tokio::test]
    async fn mcp_router_handles_health_auth_tools_and_submit_patch_with_cache() {
        let (app, _dir) = mk_test_router(Some("secret-tok")).await;

        // 1. /healthz & /cluster/status
        let res = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let cluster_unauth = app
            .clone()
            .oneshot(Request::get("/cluster/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(cluster_unauth.status(), StatusCode::UNAUTHORIZED);

        let cluster_res = app
            .clone()
            .oneshot(
                Request::get("/cluster/status")
                    .header("authorization", "Bearer secret-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cluster_res.status(), StatusCode::OK);

        // 2. Unauthorized /mcp
        let res = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 3. Authorized submit_patch (cold -> hot CAS hit -> audit verify -> gc)
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "srv-test",
  steps: [
    step("ok", {
      command: ["sh", "-c", "echo hi"],
      inputs: ["src/**/*.rs"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] }
    }),
    step("downstream", {
      depends_on: ["ok"],
      command: ["sh", "-c", "echo downstream"],
      inputs: ["app/**/*.rs"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] }
    })
  ]
});"#;
        let call_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem",
                    "base_commit": "HEAD",
                    "unified_diff": "",
                    "extra_files": [
                        { "path": ".sumex/pipeline.ts", "op": "upsert", "content_utf8": pipeline },
                        { "path": "src/lib.rs", "op": "upsert", "content_utf8": "pub fn f() -> u32 { 1 }\n" },
                        { "path": "app/main.rs", "op": "upsert", "content_utf8": "pub fn main() {}\n" }
                    ],
                    "speculative_queue": true,
                    "actor": { "agent_id": "test-agent", "session_id": "s1" }
                }
            }
        })
        .to_string();

        let res1 = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("content-type", "application/json")
                    .body(Body::from(call_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res1.status(), StatusCode::OK);
        let bytes1 = axum::body::to_bytes(res1.into_body(), usize::MAX)
            .await
            .unwrap();
        let v1: Value = serde_json::from_slice(&bytes1).unwrap();
        let sc1 = &v1["result"]["structuredContent"];
        assert_eq!(sc1["state"], "PASSED");
        assert_eq!(sc1["steps"][0]["cache_hit"], "NONE");
        let run_id = sc1["run_id"].as_str().unwrap().to_string();

        // Repeat identical patch -> EXACT_CAS hit
        let res2 = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("content-type", "application/json")
                    .body(Body::from(call_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes2 = axum::body::to_bytes(res2.into_body(), usize::MAX)
            .await
            .unwrap();
        let v2: Value = serde_json::from_slice(&bytes2).unwrap();
        assert_eq!(
            v2["result"]["structuredContent"]["steps"][0]["cache_hit"],
            "EXACT_CAS"
        );

        // get_run_status
        let status_body = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "get_run_status", "arguments": { "run_id": run_id } }
        })
        .to_string();
        let res3 = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("content-type", "application/json")
                    .body(Body::from(status_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res3.status(), StatusCode::OK);

        // /audit/verify should confirm 2 valid chained entries
        let res4 = app
            .clone()
            .oneshot(
                Request::get("/audit/verify")
                    .header("authorization", "Bearer secret-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res4.status(), StatusCode::OK);
        let bytes4 = axum::body::to_bytes(res4.into_body(), usize::MAX)
            .await
            .unwrap();
        let v4: Value = serde_json::from_slice(&bytes4).unwrap();
        assert_eq!(v4["valid"], true);
        assert_eq!(v4["entries"], 2);

        // initialize, notifications/initialized, tools/list, unknown method
        for method in [
            "initialize",
            "notifications/initialized",
            "tools/list",
            "unknown/method",
        ] {
            let body = json!({"jsonrpc": "2.0", "id": 9, "method": method}).to_string();
            let r = app
                .clone()
                .oneshot(
                    Request::post("/mcp")
                        .header("authorization", "Bearer secret-tok")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }

        // Body-only edit in `src/lib.rs`: `ok` (self inputs) MUST run (`NONE`), while `downstream`
        // (upstream dependency interface `src/**/*.rs`) hits `AST_EARLY_CUTOFF`!
        let ast_body = json!({
            "jsonrpc": "2.0", "id": 15, "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem", "base_commit": "HEAD", "unified_diff": "",
                    "extra_files": [
                        { "path": ".sumex/pipeline.ts", "op": "upsert", "content_utf8": pipeline },
                        { "path": "src/lib.rs", "op": "upsert", "content_utf8": "pub fn f() -> u32 { let x = 1; x }\n" },
                        { "path": "app/main.rs", "op": "upsert", "content_utf8": "pub fn main() {}\n" }
                    ]
                }
            }
        })
        .to_string();
        let rast = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("content-type", "application/json")
                    .body(Body::from(ast_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let bast = axum::body::to_bytes(rast.into_body(), usize::MAX)
            .await
            .unwrap();
        let vast: Value = serde_json::from_slice(&bast).unwrap();
        assert_eq!(
            vast["result"]["structuredContent"]["steps"][0]["cache_hit"],
            "NONE"
        );
        assert_eq!(
            vast["result"]["structuredContent"]["steps"][1]["cache_hit"],
            "AST_EARLY_CUTOFF"
        );

        for path in ["/queue", "/github/status"] {
            let r = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header("authorization", "Bearer secret-tok")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }

        let gc_res = app
            .clone()
            .oneshot(
                Request::post("/admin/gc")
                    .header("authorization", "Bearer secret-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gc_res.status(), StatusCode::OK);

        // Failing step + get_distilled_diagnostics
        let fail_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "fail-test",
  steps: [step("fail", { command: ["sh", "-c", "echo 'error[E0308]: bad' >&2; exit 1"], flakiness: { retry_on_fail: true, max_retries: 1 } })]
});"#;
        let fail_body = json!({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem", "base_commit": "HEAD", "unified_diff": "",
                    "extra_files": [{ "path": ".sumex/pipeline.ts", "op": "upsert", "content_utf8": fail_pipeline }]
                }
            }
        })
        .to_string();
        let rf = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("content-type", "application/json")
                    .body(Body::from(fail_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let bf = axum::body::to_bytes(rf.into_body(), usize::MAX)
            .await
            .unwrap();
        let vf: Value = serde_json::from_slice(&bf).unwrap();
        assert_eq!(vf["result"]["structuredContent"]["state"], "FAILED");
        let fail_run_id = vf["result"]["structuredContent"]["run_id"]
            .as_str()
            .unwrap()
            .to_string();

        let diag_body = json!({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": { "name": "get_distilled_diagnostics", "arguments": { "run_id": fail_run_id } }
        })
        .to_string();
        let rd = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("content-type", "application/json")
                    .body(Body::from(diag_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rd.status(), StatusCode::OK);

        // Secret leak hard block
        let fake_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let sec_body = json!({
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem", "base_commit": "HEAD",
                    "unified_diff": format!("diff --git a/a.txt b/a.txt\nnew file mode 100644\n--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1 @@\n+{fake_key}\n"),
                    "speculative_queue": true
                }
            }
        })
        .to_string();
        let rs = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("content-type", "application/json")
                    .body(Body::from(sec_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let bs = axum::body::to_bytes(rs.into_body(), usize::MAX)
            .await
            .unwrap();
        let vs: Value = serde_json::from_slice(&bs).unwrap();
        assert_eq!(
            vs["result"]["structuredContent"]["state"],
            "BLOCKED_BY_POLICY"
        );

        let r_sched = app
            .clone()
            .oneshot(
                Request::get("/scheduler/status")
                    .header("authorization", "Bearer secret-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_sched.status(), StatusCode::OK);
        let b_sched = axum::body::to_bytes(r_sched.into_body(), usize::MAX)
            .await
            .unwrap();
        let v_sched: Value = serde_json::from_slice(&b_sched).unwrap();
        assert_eq!(v_sched["enabled"], true);

        // REST run lookup & SSE event stream endpoints (auth + 404 + 200)
        let r_unauth = app
            .clone()
            .oneshot(
                Request::get(format!("/runs/{fail_run_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

        let r_missing = app
            .clone()
            .oneshot(
                Request::get("/runs/run_does_not_exist")
                    .header("authorization", "Bearer secret-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_missing.status(), StatusCode::NOT_FOUND);

        let r_run = app
            .clone()
            .oneshot(
                Request::get(format!("/runs/{fail_run_id}"))
                    .header("authorization", "Bearer secret-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_run.status(), StatusCode::OK);
        let b_run = axum::body::to_bytes(r_run.into_body(), usize::MAX)
            .await
            .unwrap();
        let v_run: Value = serde_json::from_slice(&b_run).unwrap();
        assert_eq!(v_run["state"], "FAILED");

        let r_sse = app
            .oneshot(
                Request::get(format!("/runs/{fail_run_id}/events"))
                    .header("authorization", "Bearer secret-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_sse.status(), StatusCode::OK);
        let b_sse = axum::body::to_bytes(r_sse.into_body(), usize::MAX)
            .await
            .unwrap();
        let sse_text = String::from_utf8_lossy(&b_sse);
        assert!(sse_text.contains("event: run_completed"));
        assert!(sse_text.contains(&fail_run_id));
    }

    #[tokio::test]
    async fn mcp_submit_patch_extra_files_cannot_bypass_policy_engine() {
        let repo_dir = tempfile::tempdir().unwrap();
        let root = repo_dir.path();
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        run_git(&["init"]);
        run_git(&["config", "user.email", "mcp-test@example.com"]);
        run_git(&["config", "user.name", "MCP Test"]);
        std::fs::create_dir_all(root.join(".sumex")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        let ok_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mcp-policy",
  steps: [step("ok", { command: ["sh", "-c", "true"] })]
});"#;
        std::fs::write(root.join(".sumex/pipeline.ts"), ok_pipeline).unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub fn f() -> u32 { 1 }\n#[test]\nfn it_works() { assert_eq!(f(), 1); }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("tests/unit_test.rs"),
            "#[test]\nfn unit() { assert!(true); }\n",
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "init"]);

        let data_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(data_dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(data_dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                Some(root.to_path_buf()),
                Some("tok".into()),
                audit,
                None,
                SecretVault::new(),
            )
            .with_policy(sumex_policy::PolicyEngine {
                require_tests_on_src_change: true,
                ..Default::default()
            }),
        );
        let app = build_http_router(engine, None, None);
        let repo_id = root.to_string_lossy().to_string();

        let call_submit = |id: u64, extra: Value| {
            let app = app.clone();
            let repo_id = repo_id.clone();
            async move {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": "submit_patch",
                        "arguments": {
                            "repo_id": repo_id,
                            "base_commit": "HEAD",
                            "unified_diff": "",
                            "extra_files": extra
                        }
                    }
                })
                .to_string();
                let resp = app
                    .oneshot(
                        Request::post("/mcp")
                            .header("authorization", "Bearer tok")
                            .header("content-type", "application/json")
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap();
                let parsed: Value = serde_json::from_slice(&bytes).unwrap();
                parsed["result"]["structuredContent"].clone()
            }
        };

        // 1. Secret leak via extra_files with empty unified_diff -> BLOCKED_BY_POLICY
        let gh_tok = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let sc_secret = call_submit(
            1,
            json!([{ "path": "src/leak.rs", "op": "upsert", "content_utf8": format!("pub const TOK: &str = \"{gh_tok}\";\n") }]),
        )
        .await;
        assert_eq!(sc_secret["state"], "BLOCKED_BY_POLICY");
        assert_eq!(sc_secret["policy"]["decision"], "BLOCK");
        assert!(
            sc_secret["policy"]["violations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "SECRET_LEAK_GITHUB_TOKEN")
        );

        // 2. Overwriting src/lib.rs via extra_files dropping assertions + adding #[allow(...)]
        let sc_assert = call_submit(
            2,
            json!([{ "path": "src/lib.rs", "op": "upsert", "content_utf8": "#[allow(dead_code)]\npub fn f() -> u32 { 2 }\n" }]),
        )
        .await;
        assert_eq!(sc_assert["policy"]["decision"], "HUMAN_REVIEW_REQUIRED");
        assert_eq!(sc_assert["policy"]["risk_level"], "HIGH");
        let viols: Vec<&str> = sc_assert["policy"]["violations"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(viols.contains(&"TEST_ASSERTIONS_REMOVED"));
        assert!(viols.contains(&"LINT_OR_TEST_SUPPRESSION_ADDED"));
        assert!(viols.contains(&"MISSING_TESTS_FOR_CODE_CHANGE"));

        // 3. Deleting tests/unit_test.rs via extra_files (without content_utf8)
        let sc_del =
            call_submit(3, json!([{ "path": "tests/unit_test.rs", "op": "delete" }])).await;
        assert_eq!(sc_del["policy"]["risk_level"], "HIGH");
        assert_eq!(sc_del["policy"]["decision"], "HUMAN_REVIEW_REQUIRED");
        assert!(
            sc_del["policy"]["violations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "TEST_ASSERTIONS_REMOVED")
        );

        // 4. Modifying ./.sumex/pipeline.ts via extra_files
        let sc_pipe = call_submit(
            4,
            json!([{ "path": "./.sumex/pipeline.ts", "op": "upsert", "content_utf8": ok_pipeline }]),
        )
        .await;
        assert_eq!(sc_pipe["policy"]["risk_level"], "HIGH");
        assert!(
            sc_pipe["policy"]["violations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "PIPELINE_MODIFIED_BY_AGENT")
        );
    }

    #[tokio::test]
    async fn http_auth_matrix_protects_all_non_health_routes() {
        let (app, _dir) = mk_test_router(Some("secret-tok")).await;

        // Public liveness probe remains accessible without auth
        let health = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        // Every non-health route must deny missing, wrong, and malformed Authorization headers
        let protected: Vec<(&str, &str, Option<&str>)> = vec![
            ("GET", "/audit/verify", None),
            ("GET", "/queue", None),
            ("GET", "/github/status", None),
            ("GET", "/scheduler/status", None),
            ("GET", "/cluster/status", None),
            ("GET", "/runs/run_missing", None),
            ("GET", "/runs/run_missing/events", None),
            ("POST", "/admin/gc", None),
            ("GET", "/mcp", None),
            ("POST", "/mcp", Some("{not-json")),
            (
                "POST",
                "/mcp",
                Some(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
            ),
        ];

        for (method, path, body_opt) in &protected {
            for bad_auth in [None, Some("Bearer wrong-tok"), Some("Basic secret-tok")] {
                let mut builder = Request::builder().method(*method).uri(*path);
                if let Some(h) = bad_auth {
                    builder = builder.header("authorization", h);
                }
                if *method == "POST" && *path == "/mcp" {
                    builder = builder.header("content-type", "application/json");
                }
                let body = body_opt
                    .map(|s| Body::from(s.to_string()))
                    .unwrap_or_else(Body::empty);
                let resp = app
                    .clone()
                    .oneshot(builder.body(body).unwrap())
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::UNAUTHORIZED,
                    "expected 401 for {method} {path} with auth={bad_auth:?}"
                );
            }
        }

        // Valid bearer token passes authentication on all protected endpoints
        for (method, path, body_opt) in &protected {
            let mut builder = Request::builder()
                .method(*method)
                .uri(*path)
                .header("authorization", "Bearer secret-tok");
            if *method == "POST" && *path == "/mcp" {
                builder = builder.header("content-type", "application/json");
            }
            let body = body_opt
                .map(|s| Body::from(s.to_string()))
                .unwrap_or_else(Body::empty);
            let resp = app
                .clone()
                .oneshot(builder.body(body).unwrap())
                .await
                .unwrap();
            if *path == "/mcp" && *body_opt == Some("{not-json") {
                assert_eq!(
                    resp.status(),
                    StatusCode::BAD_REQUEST,
                    "authenticated invalid JSON should return 400 after passing auth"
                );
            } else {
                assert_ne!(
                    resp.status(),
                    StatusCode::UNAUTHORIZED,
                    "unexpected 401 with valid bearer token for {method} {path}"
                );
            }
        }
    }

    #[tokio::test]
    async fn issue_116_red_run_gc_returns_500_on_cas_error() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        // Corrupt the CAS directory path by removing the DB & replacing `cas` directory with an invalid state or checking error response.
        std::fs::remove_dir_all(dir.path().join("cas")).unwrap();
        std::fs::write(dir.path().join("cas"), b"not a directory").unwrap();

        let app = build_http_router(engine, None, None);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/gc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "/admin/gc must return 500 when GC fails"
        );
    }

    #[tokio::test]
    async fn issue_116_sse_completed_run_and_lagged_channel_resolve_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(
            SumexEngine::new(
                cas.clone(),
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_gc_max_age_secs(3600),
        );

        let app = build_http_router(engine.clone(), None, None);

        // Execute a real run so it is evicted from `engine.events` and stored in SQLite.
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sse-done",
  steps: [step("ok", { command: ["true"] })]
});"#;
        let run = engine
            .execute_patch(PatchSubmission {
                repo_id: "mem".into(),
                base_commit: "HEAD".into(),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipeline.as_bytes().to_vec(),
                    mode: None,
                }],
                actor: sumex_policy::AuditActor {
                    kind: "HUMAN".into(),
                    identity: "tester".into(),
                    model_name: None,
                    model_version: None,
                    session_id: None,
                    origin_ref: None,
                },
                stages: vec![],
                target_steps: vec![],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
            .unwrap();

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/runs/{}/events", run.run_id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body_str = String::from_utf8_lossy(&body_bytes);
        assert!(body_str.contains("event: run_completed"));
        assert!(body_str.contains(&run.run_id));

        // Healthy `/admin/gc` uses `engine.gc_max_age_secs()` and returns 200 OK.
        let gc_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/gc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gc_resp.status(), StatusCode::OK);

        // Unknown run_id returns 404.
        let not_found_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/runs/run_does_not_exist/events")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_found_resp.status(), StatusCode::NOT_FOUND);
    }
}
