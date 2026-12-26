// SPDX-License-Identifier: Apache-2.0

use super::HttpState;
use super::sse::{
    is_terminal_run_state, pb_policy_to_json, pb_run_state_str, pb_step_to_json,
    run_event_to_mcp_progress,
};
use super::tools::{
    ToolDispatchError, dispatch_tool, map_async_submit_error, mcp_tool_definitions,
    parse_submit_patch_args, run_result_to_tool_payload,
};
use crate::engine::{DEFAULT_MAX_ACTIVE_ASYNC_RUNS, SumexEngine, pb};
use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::stream;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;

pub(super) const MAX_JSONRPC_BATCH_SIZE: usize = 32;

fn accepts_sse(headers: &HeaderMap) -> bool {
    headers
        .get_all(axum::http::header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.to_ascii_lowercase().contains("text/event-stream"))
}

fn extract_streaming_submit_patch(
    raw: &Value,
) -> Option<(Value, Value, serde_json::Map<String, Value>)> {
    let obj = raw.as_object()?;
    let id = obj.get("id")?.clone();
    if !id.is_string() && !id.is_number() && !id.is_null() {
        return None;
    }
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return None;
    }
    if obj.get("method").and_then(|v| v.as_str()) != Some("tools/call") {
        return None;
    }
    let params = obj.get("params")?.as_object()?;
    if params.get("name").and_then(|v| v.as_str()) != Some("submit_patch") {
        return None;
    }
    let token = params
        .get("_meta")
        .and_then(|m| m.as_object())
        .and_then(|m| m.get("progressToken"))
        .filter(|t| t.is_string() || t.is_number())?
        .clone();
    let args = match params.get("arguments") {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(map)) => {
            if matches!(
                map.get("wait_for_completion"),
                None | Some(Value::Null) | Some(Value::Bool(true))
            ) {
                map.clone()
            } else {
                return None;
            }
        }
        Some(_) => return None,
    };
    Some((id, token, args))
}

fn tool_result_resp(id: Value, payload: &Value) -> Value {
    ok_resp(
        id,
        json!({
            "content": [{ "type": "text", "text": serde_json::to_string(payload).unwrap_or_default() }],
            "structuredContent": payload,
            "isError": false
        }),
    )
}

fn tool_error_resp(id: Value, err: ToolDispatchError) -> Value {
    match err {
        ToolDispatchError::InvalidParams(msg) => err_resp(id, -32602, &msg),
        ToolDispatchError::Overloaded(msg) => err_resp(id, -32029, &msg),
        ToolDispatchError::Execution(msg) => ok_resp(
            id,
            json!({
                "content": [{ "type": "text", "text": msg }],
                "isError": true
            }),
        ),
    }
}

fn completed_event_to_tool_payload(ev: &pb::RunEvent, c: &pb::RunCompletedEvent) -> Value {
    let bundle =
        (!c.provenance_bundle_cas_hash.is_empty()).then_some(c.provenance_bundle_cas_hash.as_str());
    json!({
        "run_id": ev.run_id,
        "state": pb_run_state_str(c.final_state),
        "virtual_tree_hash": "",
        "patch_to_feedback_ms": c.patch_to_feedback_ms,
        "policy": c.policy.as_ref().map(pb_policy_to_json),
        "steps": c.steps.iter().map(pb_step_to_json).collect::<Vec<_>>(),
        "provenance_cas_hash": c.provenance_cas_hash,
        "provenance_bundle_cas_hash": bundle,
        "eval_verdicts": Value::Array(vec![]),
        "diagnostics_available": false,
        "inline_diagnostics": [],
    })
}

async fn handle_streaming_submit_patch(
    state: HttpState,
    id: Value,
    progress_token: Value,
    args_obj: serde_json::Map<String, Value>,
) -> Response {
    let parsed = match parse_submit_patch_args(&args_obj) {
        Ok(p) => p,
        Err(err) => return (StatusCode::OK, Json(tool_error_resp(id, err))).into_response(),
    };
    let Ok(sse_permit) = state.sse_semaphore.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let accepted = match state
        .engine
        .submit_patch_async(parsed.submission, DEFAULT_MAX_ACTIVE_ASYNC_RUNS)
        .await
    {
        Ok(a) => a,
        Err(err) => {
            let mapped = map_async_submit_error(&state.engine, err);
            return (StatusCode::OK, Json(tool_error_resp(id, mapped))).into_response();
        }
    };
    let run_id = accepted.run_id;
    let Some((history, rx)) = state.engine.subscribe_async_run(&run_id).await else {
        let engine = state.engine.clone();
        let sse_stream = stream::once(async move {
            let _permit = sse_permit;
            let resp = match engine.get_run(&run_id).await {
                Ok(Some(run)) => tool_result_resp(id, &run_result_to_tool_payload(run)),
                Ok(None) => tool_error_resp(
                    id,
                    ToolDispatchError::Execution(format!("run '{run_id}' not found")),
                ),
                Err(e) => tool_error_resp(
                    id,
                    ToolDispatchError::Execution(engine.redact_str(&e.to_string())),
                ),
            };
            Ok::<Event, Infallible>(Event::default().event("message").data(resp.to_string()))
        });
        return Sse::new(sse_stream)
            .keep_alive(KeepAlive::default())
            .into_response();
    };

    let engine = state.engine.clone();
    let idle_timeout = state.sse_idle_timeout;
    let shutdown_rx = engine.shutdown_rx();
    let pending: VecDeque<pb::RunEvent> = history.into();
    let sse_stream = stream::unfold(
        (
            pending,
            rx,
            engine,
            run_id,
            id,
            progress_token,
            0_u64,
            false,
            sse_permit,
            idle_timeout,
            shutdown_rx,
        ),
        |(
            mut pending,
            mut rx,
            engine,
            run_id,
            id,
            progress_token,
            mut seq,
            done,
            permit,
            idle_timeout,
            mut shutdown_rx,
        )| async move {
            if done {
                return None;
            }
            loop {
                let ev = if let Some(ev) = pending.pop_front() {
                    ev
                } else {
                    let recv_res = tokio::select! {
                        () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => return None,
                        res = tokio::time::timeout(idle_timeout, rx.recv()) => res,
                    };
                    match recv_res {
                        Err(_) => return None,
                        Ok(Ok(ev)) => ev,
                        Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                            if let Ok(Some(run)) = engine.get_run(&run_id).await
                                && is_terminal_run_state(&run.state)
                            {
                                let resp = tool_result_resp(id, &run_result_to_tool_payload(run));
                                return Some((
                                    Ok::<Event, Infallible>(
                                        Event::default().event("message").data(resp.to_string()),
                                    ),
                                    (
                                        pending,
                                        rx,
                                        engine,
                                        run_id,
                                        Value::Null,
                                        progress_token,
                                        seq,
                                        true,
                                        permit,
                                        idle_timeout,
                                        shutdown_rx,
                                    ),
                                ));
                            }
                            continue;
                        }
                        Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                            let resp = match engine.get_run(&run_id).await {
                                Ok(Some(run)) => {
                                    tool_result_resp(id, &run_result_to_tool_payload(run))
                                }
                                Ok(None) => tool_error_resp(
                                    id,
                                    ToolDispatchError::Execution(format!(
                                        "run '{run_id}' not found"
                                    )),
                                ),
                                Err(e) => tool_error_resp(
                                    id,
                                    ToolDispatchError::Execution(engine.redact_str(&e.to_string())),
                                ),
                            };
                            return Some((
                                Ok::<Event, Infallible>(
                                    Event::default().event("message").data(resp.to_string()),
                                ),
                                (
                                    pending,
                                    rx,
                                    engine,
                                    run_id,
                                    Value::Null,
                                    progress_token,
                                    seq,
                                    true,
                                    permit,
                                    idle_timeout,
                                    shutdown_rx,
                                ),
                            ));
                        }
                    }
                };
                if let Some(pb::run_event::Payload::RunCompleted(completed)) = &ev.payload {
                    let payload = match engine.get_run(&run_id).await {
                        Ok(Some(run)) => run_result_to_tool_payload(run),
                        _ => completed_event_to_tool_payload(&ev, completed),
                    };
                    let resp = tool_result_resp(id, &payload);
                    return Some((
                        Ok::<Event, Infallible>(
                            Event::default().event("message").data(resp.to_string()),
                        ),
                        (
                            pending,
                            rx,
                            engine,
                            run_id,
                            Value::Null,
                            progress_token,
                            seq,
                            true,
                            permit,
                            idle_timeout,
                            shutdown_rx,
                        ),
                    ));
                }
                let next_seq = seq.saturating_add(1);
                if let Some(notif) = run_event_to_mcp_progress(&ev, &progress_token, next_seq) {
                    seq = next_seq;
                    return Some((
                        Ok::<Event, Infallible>(
                            Event::default().event("message").data(notif.to_string()),
                        ),
                        (
                            pending,
                            rx,
                            engine,
                            run_id,
                            id,
                            progress_token,
                            seq,
                            false,
                            permit,
                            idle_timeout,
                            shutdown_rx,
                        ),
                    ));
                }
            }
        },
    );
    Sse::new(sse_stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

pub(super) async fn handle_mcp_post(
    State(state): State<HttpState>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response {
    let raw: Value = match payload {
        Ok(Json(v)) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(err_resp(Value::Null, -32700, &format!("parse error: {e}"))),
            )
                .into_response();
        }
    };

    if accepts_sse(&headers)
        && let Some((id, progress_token, args)) = extract_streaming_submit_patch(&raw)
    {
        return handle_streaming_submit_patch(state, id, progress_token, args).await;
    }

    match raw {
        Value::Object(_) => match process_jsonrpc_item(&state.engine, raw).await {
            Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
            None => (StatusCode::ACCEPTED, axum::body::Body::empty()).into_response(),
        },
        Value::Array(items) => {
            if items.is_empty() {
                return (
                    StatusCode::OK,
                    Json(err_resp(
                        Value::Null,
                        -32600,
                        "invalid request: empty batch",
                    )),
                )
                    .into_response();
            }
            if items.len() > MAX_JSONRPC_BATCH_SIZE {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(err_resp(
                        Value::Null,
                        -32600,
                        "invalid request: batch size exceeds maximum of 32",
                    )),
                )
                    .into_response();
            }
            let mut responses = Vec::new();
            for item in items {
                if let Some(resp) = process_jsonrpc_item(&state.engine, item).await {
                    responses.push(resp);
                }
            }
            if responses.is_empty() {
                (StatusCode::ACCEPTED, axum::body::Body::empty()).into_response()
            } else {
                (StatusCode::OK, Json(Value::Array(responses))).into_response()
            }
        }
        _ => (
            StatusCode::OK,
            Json(err_resp(
                Value::Null,
                -32600,
                "invalid request: expected JSON object or array",
            )),
        )
            .into_response(),
    }
}

pub(super) async fn process_jsonrpc_item(engine: &Arc<SumexEngine>, raw: Value) -> Option<Value> {
    let Some(obj) = raw.as_object() else {
        return Some(err_resp(
            Value::Null,
            -32600,
            "invalid request: expected JSON object",
        ));
    };

    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    if has_id && !id.is_string() && !id.is_number() && !id.is_null() {
        return Some(err_resp(
            Value::Null,
            -32600,
            "invalid request: id must be string, number, or null",
        ));
    }

    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Some(err_resp(
            id,
            -32600,
            "invalid request: jsonrpc must be \"2.0\"",
        ));
    }

    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return Some(err_resp(
            id,
            -32600,
            "invalid request: missing string method",
        ));
    };

    let params = match obj.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(v) if v.is_object() || v.is_array() => v.clone(),
        Some(_) => {
            if !has_id {
                return None;
            }
            return Some(err_resp(
                id,
                -32602,
                "invalid params: expected object or array",
            ));
        }
    };

    // JSON-RPC 2.0 notifications omit `id` and MUST NOT receive a response body.
    if !has_id {
        return None;
    }

    let resp = match method {
        "initialize" => ok_resp(
            id,
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "sumex-mcp", "version": env!("CARGO_PKG_VERSION") }
            }),
        ),
        "notifications/initialized" | "ping" => ok_resp(id, json!({})),
        "tools/list" => ok_resp(id, json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => {
            let Some(p_obj) = params.as_object() else {
                return Some(err_resp(id, -32602, "invalid params: expected object"));
            };
            let Some(name) = p_obj.get("name").and_then(|v| v.as_str()) else {
                return Some(err_resp(id, -32602, "invalid params: missing tool name"));
            };
            let args = match p_obj.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v) if v.is_object() => v.clone(),
                Some(_) => {
                    return Some(err_resp(
                        id,
                        -32602,
                        "invalid params: arguments must be an object",
                    ));
                }
            };
            match dispatch_tool(engine, name, args).await {
                Ok(payload) => tool_result_resp(id, &payload),
                Err(err) => tool_error_resp(id, err),
            }
        }
        other => err_resp(id, -32601, &format!("method not found: {other}")),
    };

    Some(resp)
}

pub(super) fn ok_resp(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

pub(super) fn err_resp(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::super::tools::{parse_optional_nonneg_usize, require_nonempty_str_arg};
    use super::*;
    use crate::engine::AsyncSubmitError;
    use axum::http::HeaderValue;
    use sumex_core::CasStore;
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;

    #[test]
    fn issue_301_accepts_sse_matches_case_insensitively() {
        let mut h = HeaderMap::new();
        assert!(!accepts_sse(&h));
        h.insert(
            axum::http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        );
        assert!(!accepts_sse(&h));
        h.append(
            axum::http::header::ACCEPT,
            HeaderValue::from_static("Text/Event-Stream; charset=utf-8"),
        );
        assert!(accepts_sse(&h));
    }

    #[test]
    fn issue_301_extract_streaming_submit_patch_validates_all_gates() {
        let valid_str_tok = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": { "progressToken": "tok-1" },
                "name": "submit_patch",
                "arguments": { "repo_id": "r", "wait_for_completion": true }
            }
        });
        assert!(extract_streaming_submit_patch(&valid_str_tok).is_some());

        let valid_num_tok_no_args = json!({
            "jsonrpc": "2.0",
            "id": "abc",
            "method": "tools/call",
            "params": {
                "_meta": { "progressToken": 7 },
                "name": "submit_patch"
            }
        });
        let (id, tok, args) = extract_streaming_submit_patch(&valid_num_tok_no_args).unwrap();
        assert_eq!(id, "abc");
        assert_eq!(tok, 7);
        assert!(args.is_empty());

        let valid_null_args = json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "method": "tools/call",
            "params": {
                "_meta": { "progressToken": "tok-null" },
                "name": "submit_patch",
                "arguments": Value::Null
            }
        });
        assert!(extract_streaming_submit_patch(&valid_null_args).is_some());

        let invalid_cases = [
            json!("not-an-object"),
            json!({ "jsonrpc": "2.0", "method": "tools/call", "params": { "_meta": { "progressToken": "t" }, "name": "submit_patch" } }),
            json!({ "jsonrpc": "2.0", "id": true, "method": "tools/call", "params": { "_meta": { "progressToken": "t" }, "name": "submit_patch" } }),
            json!({ "jsonrpc": "1.0", "id": 1, "method": "tools/call", "params": { "_meta": { "progressToken": "t" }, "name": "submit_patch" } }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": { "_meta": { "progressToken": "t" }, "name": "submit_patch" } }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "_meta": { "progressToken": "t" }, "name": "get_run_status" } }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "_meta": { "progressToken": Value::Null }, "name": "submit_patch" } }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "_meta": { "progressToken": true }, "name": "submit_patch" } }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "_meta": { "progressToken": {} }, "name": "submit_patch" } }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "_meta": { "progressToken": "t" }, "name": "submit_patch", "arguments": { "wait_for_completion": false } } }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "_meta": { "progressToken": "t" }, "name": "submit_patch", "arguments": "bad" } }),
        ];
        for case in invalid_cases {
            assert!(
                extract_streaming_submit_patch(&case).is_none(),
                "expected None for {case}"
            );
        }
    }

    #[test]
    fn issue_301_completed_event_to_tool_payload_handles_empty_and_present_bundle() {
        let ev = pb::RunEvent {
            run_id: "run-ev".into(),
            timestamp_unix_ms: 10,
            payload: None,
        };
        let empty = pb::RunCompletedEvent {
            final_state: pb::RunState::Passed as i32,
            patch_to_feedback_ms: 42,
            steps: vec![pb::StepSummary {
                step_id: "lint".into(),
                state: pb::RunState::Passed as i32,
                exit_code: 0,
                duration_ms: 5,
                ..Default::default()
            }],
            policy: Some(pb::PolicySummary {
                risk_level: "LOW".into(),
                decision: "AUTOMERGE".into(),
                ..Default::default()
            }),
            provenance_cas_hash: "sha256:p".into(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts: vec![],
        };
        let p_empty = completed_event_to_tool_payload(&ev, &empty);
        assert_eq!(p_empty["run_id"], "run-ev");
        assert_eq!(p_empty["state"], "PASSED");
        assert_eq!(p_empty["patch_to_feedback_ms"], 42);
        assert_eq!(p_empty["policy"]["decision"], "AUTO_MERGE");
        assert_eq!(p_empty["steps"][0]["step_id"], "lint");
        assert_eq!(p_empty["provenance_cas_hash"], "sha256:p");
        assert!(p_empty["provenance_bundle_cas_hash"].is_null());

        let mut with_bundle = empty;
        with_bundle.provenance_bundle_cas_hash = "sha256:bundle".into();
        let p_bundle = completed_event_to_tool_payload(&ev, &with_bundle);
        assert_eq!(p_bundle["provenance_bundle_cas_hash"], "sha256:bundle");
    }

    #[tokio::test]
    async fn issue_301_tool_arg_helpers_and_async_error_mapping() {
        let obj = json!({
            "ok": "  run_1  ",
            "blank": "   ",
            "num": 42,
            "neg": -1,
            "null_v": Value::Null,
        });
        let map = obj.as_object().unwrap();
        assert_eq!(require_nonempty_str_arg(map, "ok").unwrap(), "run_1");
        assert!(matches!(
            require_nonempty_str_arg(map, "blank"),
            Err(ToolDispatchError::InvalidParams(_))
        ));
        assert!(matches!(
            require_nonempty_str_arg(map, "missing"),
            Err(ToolDispatchError::InvalidParams(_))
        ));
        assert!(matches!(
            require_nonempty_str_arg(map, "num"),
            Err(ToolDispatchError::InvalidParams(_))
        ));
        assert_eq!(parse_optional_nonneg_usize(map, "missing").unwrap(), None);
        assert_eq!(parse_optional_nonneg_usize(map, "null_v").unwrap(), None);
        assert_eq!(parse_optional_nonneg_usize(map, "num").unwrap(), Some(42));
        assert!(matches!(
            parse_optional_nonneg_usize(map, "neg"),
            Err(ToolDispatchError::InvalidParams(_))
        ));
        let bad_actor = json!({ "repo_id": "r", "actor": "not-an-object" });
        assert!(matches!(
            super::super::tools::parse_submit_patch_args(bad_actor.as_object().unwrap()),
            Err(ToolDispatchError::InvalidParams(_))
        ));

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let secret = "opaque-secret-map-301";
        let mut vault = SecretVault::new();
        vault.insert("K", secret.to_string());
        let engine = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            vault,
        );
        assert!(matches!(
            map_async_submit_error(&engine, AsyncSubmitError::Overloaded("busy".into())),
            ToolDispatchError::Overloaded(ref m) if m == "busy"
        ));
        assert!(matches!(
            map_async_submit_error(&engine, AsyncSubmitError::ShuttingDown),
            ToolDispatchError::Overloaded(ref m) if m.contains("shutting down")
        ));
        match map_async_submit_error(
            &engine,
            AsyncSubmitError::Execution(format!("boom {secret}")),
        ) {
            ToolDispatchError::Execution(msg) => {
                assert!(!msg.contains(secret));
                assert!(msg.contains("[REDACTED_BY_SUMEX]"));
            }
            _ => panic!("expected Execution error"),
        }
    }

    #[tokio::test]
    async fn issue_301_handle_streaming_submit_patch_streams_progress_and_returns_persisted_run() {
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
        let mk_state = |sse_permits: usize| HttpState {
            engine: Arc::clone(&engine),
            github_poller: None,
            scheduler: None,
            rate_limiter: super::super::HttpRateLimiter::new(100, 100),
            http_concurrency: Arc::new(tokio::sync::Semaphore::new(8)),
            compiler_cache_concurrency: Arc::new(tokio::sync::Semaphore::new(8)),
            sse_semaphore: Arc::new(tokio::sync::Semaphore::new(sse_permits)),
            sse_idle_timeout: std::time::Duration::from_secs(5),
        };

        // 1. Invalid args -> JSON-RPC InvalidParams error.
        let bad_resp = handle_streaming_submit_patch(
            mk_state(4),
            json!(10),
            json!("tok-bad"),
            serde_json::Map::new(),
        )
        .await;
        assert_eq!(bad_resp.status(), StatusCode::OK);
        let bad_body = axum::body::to_bytes(bad_resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let bad_json: Value = serde_json::from_slice(&bad_body).unwrap();
        assert_eq!(bad_json["error"]["code"], -32602);

        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "stream-301",
  steps: [step("ok", { command: ["echo", "hi"] })]
});"#;
        let args = json!({
            "repo_id": "org/stream-301",
            "base_commit": "HEAD",
            "wait_for_completion": true,
            "extra_files": [{
                "path": ".sumex/pipeline.ts",
                "op": "upsert",
                "content_utf8": pipeline,
                "mode": 0o100644
            }]
        })
        .as_object()
        .unwrap()
        .clone();

        // 2. Exhausted SSE semaphore -> 429 TOO_MANY_REQUESTS.
        let full_resp =
            handle_streaming_submit_patch(mk_state(0), json!(11), json!("tok-429"), args.clone())
                .await;
        assert_eq!(full_resp.status(), StatusCode::TOO_MANY_REQUESTS);

        // 3. Passing streaming run -> SSE progress + persisted run payload (non-empty virtual_tree_hash).
        let resp =
            handle_streaming_submit_patch(mk_state(4), json!(42), json!("tok-301"), args).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("text/event-stream"), "unexpected ct={ct}");

        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        let frames: Vec<Value> = text
            .lines()
            .filter_map(|line| line.strip_prefix("data:").map(str::trim))
            .filter(|data| !data.is_empty())
            .map(|data| serde_json::from_str::<Value>(data).unwrap())
            .collect();
        assert!(
            frames.iter().any(|f| {
                f["method"] == "notifications/progress" && f["params"]["progressToken"] == "tok-301"
            }),
            "expected progress notification in {frames:?}"
        );
        let final_frame = frames
            .iter()
            .find(|f| f["id"] == 42)
            .unwrap_or_else(|| panic!("expected final response frame in {frames:?}"));
        assert_eq!(final_frame["result"]["isError"], false);
        let payload_text = final_frame["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        let payload: Value = serde_json::from_str(payload_text).unwrap();
        assert_eq!(payload["state"], "PASSED");
        let vth = payload["virtual_tree_hash"].as_str().unwrap_or("");
        assert!(
            vth.starts_with("sha256:"),
            "expected persisted virtual_tree_hash from run_result_to_tool_payload, got {payload}"
        );
        assert!(
            !payload["provenance_cas_hash"]
                .as_str()
                .unwrap_or("")
                .is_empty()
        );
        assert!(!payload["run_id"].as_str().unwrap_or("").is_empty());
    }
}
