// SPDX-License-Identifier: Apache-2.0

use super::tools::{ToolDispatchError, dispatch_tool, mcp_tool_definitions};
use super::{HttpState, validate_origin_and_host};
use crate::engine::SumexEngine;
use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

pub(super) const MAX_JSONRPC_BATCH_SIZE: usize = 32;
pub(super) async fn handle_mcp_post(
    State(state): State<HttpState>,
    headers: HeaderMap,
    payload: Result<Json<Value>, JsonRejection>,
) -> Response {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    if !state.engine.verify_bearer(auth) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if let Err(code) = validate_origin_and_host(&headers, state.engine.http_security()) {
        return code.into_response();
    }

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

pub(super) async fn process_jsonrpc_item(engine: &SumexEngine, raw: Value) -> Option<Value> {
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
                Ok(payload) => ok_resp(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": serde_json::to_string(&payload).unwrap_or_default() }],
                        "structuredContent": payload,
                        "isError": false
                    }),
                ),
                Err(ToolDispatchError::InvalidParams(msg)) => err_resp(id, -32602, &msg),
                Err(ToolDispatchError::Overloaded(msg)) => err_resp(id, -32029, &msg),
                Err(ToolDispatchError::Execution(msg)) => ok_resp(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    }),
                ),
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
