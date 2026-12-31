// SPDX-License-Identifier: Apache-2.0

use super::HttpState;
use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue, VARY};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

const INDEX_HTML: &str = include_str!("ui/index.html");
const APP_CSS: &str = include_str!("ui/app.css");
const APP_JS: &str = include_str!("ui/app.js");

pub(super) const UI_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; require-trusted-types-for 'script'";
pub(super) const DEFAULT_TAIL_LOG_BYTES: usize = 65_536;
pub(super) const MAX_TAIL_LOG_BYTES: usize = 1_048_576;

fn apply_ui_security_headers(headers: &mut HeaderMap, content_type: &'static str) {
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(UI_CSP),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), geolocation=(), microphone=()"),
    );
}

pub(super) fn ui_index_response(status: StatusCode, vary_accept: bool) -> Response {
    let mut resp = (status, INDEX_HTML).into_response();
    apply_ui_security_headers(resp.headers_mut(), "text/html; charset=utf-8");
    if vary_accept {
        resp.headers_mut()
            .insert(VARY, HeaderValue::from_static("Accept"));
    }
    resp
}

pub(super) async fn ui_index() -> Response {
    ui_index_response(StatusCode::OK, false)
}

pub(super) async fn ui_index_run(Path(_run_id): Path<String>) -> Response {
    ui_index_response(StatusCode::OK, false)
}

pub(super) async fn ui_css() -> Response {
    let mut resp = (StatusCode::OK, APP_CSS).into_response();
    apply_ui_security_headers(resp.headers_mut(), "text/css; charset=utf-8");
    resp
}

pub(super) async fn ui_js() -> Response {
    let mut resp = (StatusCode::OK, APP_JS).into_response();
    apply_ui_security_headers(resp.headers_mut(), "text/javascript; charset=utf-8");
    resp
}

pub(super) fn prefers_html(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mut html_q = 0.0_f32;
    let mut json_q = 0.0_f32;
    for part in raw.split(',') {
        let mut segments = part.split(';').map(str::trim);
        let Some(media) = segments.next() else {
            continue;
        };
        let mut q = 1.0_f32;
        for param in segments {
            if let Some(val) = param
                .strip_prefix("q=")
                .or_else(|| param.strip_prefix("Q="))
                && let Ok(parsed) = val.trim().parse::<f32>()
            {
                q = parsed.clamp(0.0, 1.0);
            }
        }
        if media.eq_ignore_ascii_case("text/html") {
            html_q = html_q.max(q);
        } else if media.eq_ignore_ascii_case("application/json") {
            json_q = json_q.max(q);
        }
    }
    html_q > 0.0 && html_q >= json_q
}

#[derive(Debug, Deserialize)]
pub(super) struct ListRunsQuery {
    pub(super) repo_id: Option<String>,
    pub(super) state: Option<String>,
    pub(super) limit: Option<usize>,
}

pub(super) async fn list_runs_http(
    State(state): State<HttpState>,
    query: Result<Query<ListRunsQuery>, QueryRejection>,
) -> Response {
    let Query(q) = match query {
        Ok(q) => q,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid query parameters: {e}") })),
            )
                .into_response();
        }
    };
    let limit = q.limit.unwrap_or(25);
    match state
        .engine
        .cas
        .list_runs(q.repo_id.as_deref(), q.state.as_deref(), limit)
        .await
    {
        Ok(runs) => (StatusCode::OK, Json(json!({ "runs": runs }))).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct RunLogsQuery {
    pub(super) step: Option<String>,
    pub(super) tail_bytes: Option<usize>,
}

pub(super) fn clamp_tail_log_bytes(raw: Option<usize>) -> usize {
    match raw {
        None | Some(0) => DEFAULT_TAIL_LOG_BYTES,
        Some(n) => n.min(MAX_TAIL_LOG_BYTES),
    }
}

pub(super) fn slice_tail_logs(input: &str, max_bytes: usize) -> (&str, bool) {
    if max_bytes == 0 {
        return ("", !input.is_empty());
    }
    if input.len() <= max_bytes {
        return (input, false);
    }
    let start = input.ceil_char_boundary(input.len() - max_bytes);
    let tail = input.get(start..).unwrap_or("");
    (tail, true)
}

pub(super) async fn get_run_logs_http(
    State(state): State<HttpState>,
    Path(run_id): Path<String>,
    query: Result<Query<RunLogsQuery>, QueryRejection>,
) -> Response {
    let Query(q) = match query {
        Ok(q) => q,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid query parameters: {e}") })),
            )
                .into_response();
        }
    };
    let run = match state.engine.get_run(&run_id).await {
        Ok(Some(run)) => run,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let requested_step = q.step.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let step = match requested_step {
        Some(sid) => run.steps.iter().find(|s| s.step_id == sid),
        None => run
            .steps
            .iter()
            .find(|s| !s.advisory && (s.exit_code != 0 || s.state.eq_ignore_ascii_case("FAILED")))
            .or_else(|| {
                run.steps
                    .iter()
                    .find(|s| s.exit_code != 0 || !s.state.eq_ignore_ascii_case("PASSED"))
            })
            .or_else(|| run.steps.first()),
    };
    let Some(step) = step else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let raw_redacted = if step.raw_log_cas_hash.trim().is_empty() {
        String::new()
    } else {
        match state.engine.cas.get_blob(&step.raw_log_cas_hash).await {
            Ok(bytes) => state.engine.redact_str(&String::from_utf8_lossy(&bytes)),
            Err(_) => return StatusCode::NOT_FOUND.into_response(),
        }
    };
    let limit = clamp_tail_log_bytes(q.tail_bytes);
    let total_bytes = raw_redacted.len();
    let (tail, truncated) = slice_tail_logs(&raw_redacted, limit);
    (
        StatusCode::OK,
        Json(json!({
            "run_id": run.run_id,
            "step_id": step.step_id,
            "state": step.state,
            "advisory": step.advisory,
            "exit_code": step.exit_code,
            "raw_log_cas_hash": step.raw_log_cas_hash,
            "total_bytes": total_bytes,
            "returned_bytes": tail.len(),
            "truncated": truncated,
            "log": tail,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::SumexEngine;
    use crate::mcp::build_http_router;
    use axum::body::Body;
    use axum::http::Request;
    use std::sync::Arc;
    use sumex_core::{CasStore, StoredRun};
    use sumex_policy::{AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;
    use tower::ServiceExt;

    #[test]
    fn issue_305_embedded_ui_assets_have_no_dangerous_sinks_or_inline_code() {
        let lower_html = INDEX_HTML.to_ascii_lowercase();
        assert!(lower_html.contains(r#"<meta name="color-scheme" content="light dark">"#));
        assert!(lower_html.contains(r#"<html lang="en">"#));
        assert!(!lower_html.contains("<style"));
        assert!(lower_html.contains(r#"<script src="/ui/app.js" defer></script>"#));
        assert_eq!(lower_html.matches("<script").count(), 1);
        assert_eq!(lower_html.matches("<h1").count(), 1);

        let forbidden_js = [
            ".innerHTML",
            ".outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function(",
            "localStorage",
            "sessionStorage",
            "document.cookie",
        ];
        for needle in forbidden_js {
            assert!(
                !APP_JS.contains(needle),
                "ui/app.js must not contain forbidden sink or storage call: {needle}"
            );
        }
        assert!(APP_CSS.contains("color-scheme: light dark;"));
        assert!(APP_CSS.contains("light-dark("));
        assert!(APP_CSS.contains("prefers-color-scheme: dark"));
        assert!(APP_CSS.contains("@container (width < 600px)"));
        assert!(APP_CSS.contains("[aria-selected=\"true\"]::after"));
    }

    #[test]
    fn issue_305_prefers_html_and_tail_slicing_helpers() {
        let mut h = HeaderMap::new();
        assert!(!prefers_html(&h));

        h.insert("accept", HeaderValue::from_static("*/*"));
        assert!(!prefers_html(&h));

        h.insert("accept", HeaderValue::from_static("application/json"));
        assert!(!prefers_html(&h));

        h.insert(
            "accept",
            HeaderValue::from_static("text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"),
        );
        assert!(prefers_html(&h));

        h.insert(
            "accept",
            HeaderValue::from_static("application/json;q=1.0, text/html;q=0.5"),
        );
        assert!(!prefers_html(&h));

        h.insert(
            "accept",
            HeaderValue::from_static("text/html;q=0, application/json;q=0"),
        );
        assert!(!prefers_html(&h));

        h.insert(
            "accept",
            HeaderValue::from_static("TEXT/HTML;Q=0.9, application/json;q=0.9"),
        );
        assert!(prefers_html(&h));

        assert_eq!(clamp_tail_log_bytes(None), DEFAULT_TAIL_LOG_BYTES);
        assert_eq!(clamp_tail_log_bytes(Some(0)), DEFAULT_TAIL_LOG_BYTES);
        assert_eq!(clamp_tail_log_bytes(Some(42)), 42);
        assert_eq!(
            clamp_tail_log_bytes(Some(MAX_TAIL_LOG_BYTES + 1)),
            MAX_TAIL_LOG_BYTES
        );

        assert_eq!(slice_tail_logs("hello", 0), ("", true));
        assert_eq!(slice_tail_logs("", 0), ("", false));
        assert_eq!(slice_tail_logs("hello", 5), ("hello", false));
        assert_eq!(slice_tail_logs("hello", 10), ("hello", false));
        assert_eq!(slice_tail_logs("hello", 3), ("llo", true));
        // Multi-byte UTF-8 boundary ('é' is 2 bytes): requesting 3 bytes on "aé" (3 bytes) fits; 2 bytes skips split codepoint.
        assert_eq!(slice_tail_logs("aé", 2), ("é", true));
        assert_eq!(slice_tail_logs("aé", 1), ("", true));
    }

    #[tokio::test]
    async fn issue_305_ui_routes_security_headers_list_runs_and_redacted_logs() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let fake_secret = format!("ghp_{}", "z".repeat(36));
        let mut vault = SecretVault::new();
        vault.insert("GH_TOKEN", fake_secret.clone());

        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok-ui".into()),
            audit,
            None,
            vault,
        ));

        let ok_log_hash = cas.put_blob(b"build ok").await.unwrap();
        let fail_log_payload = format!("prefix-line\nleak={fake_secret}\nlast-err-line");
        let fail_log_hash = cas.put_blob(fail_log_payload.as_bytes()).await.unwrap();

        let steps_json = json!([
            {
                "step_id": "lint",
                "state": "PASSED",
                "cache_hit": "NONE",
                "duration_ms": 12,
                "exit_code": 0,
                "flaky_detected": false,
                "raw_log_cas_hash": ok_log_hash
            },
            {
                "step_id": "test",
                "state": "FAILED",
                "cache_hit": "NONE",
                "duration_ms": 99,
                "exit_code": 1,
                "flaky_detected": false,
                "raw_log_cas_hash": fail_log_hash
            }
        ])
        .to_string();

        cas.upsert_run(&StoredRun {
            run_id: "r-ui-1".into(),
            repo_id: "acme/web".into(),
            base_commit: "deadbeef".into(),
            virtual_tree_hash: "sha256:v".into(),
            state: "FAILED".into(),
            patch_to_feedback_ms: 111,
            policy_json: r#"{"risk_level":"LOW","decision":"AUTO_MERGE","violations":[],"blast_radius_score":0.1}"#.into(),
            steps_json,
            diagnostics_json: "[]".into(),
            actor_id: "dev".into(),
            actor_kind: "HUMAN".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        cas.upsert_run(&StoredRun {
            run_id: "r-ui-empty".into(),
            repo_id: "acme/empty".into(),
            base_commit: "cafe".into(),
            virtual_tree_hash: "sha256:v2".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 5,
            policy_json: r#"{"risk_level":"LOW","decision":"AUTO_MERGE","violations":[],"blast_radius_score":0.0}"#.into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        let exit0_fail_hash = cas.put_blob(b"state-only-fail").await.unwrap();
        let exit2_unk_hash = cas.put_blob(b"exit-only-fail").await.unwrap();
        for (rid, fail_state, fail_code, hash) in [
            ("r-ui-state-fail", "FAILED", 0, exit0_fail_hash),
            ("r-ui-exit-fail", "UNKNOWN", 2, exit2_unk_hash),
        ] {
            let steps = json!([
                {
                    "step_id": "prep",
                    "state": "PASSED",
                    "cache_hit": "NONE",
                    "duration_ms": 1,
                    "exit_code": 0,
                    "flaky_detected": false,
                    "raw_log_cas_hash": ok_log_hash
                },
                {
                    "step_id": "target",
                    "state": fail_state,
                    "cache_hit": "NONE",
                    "duration_ms": 2,
                    "exit_code": fail_code,
                    "flaky_detected": false,
                    "raw_log_cas_hash": hash
                }
            ])
            .to_string();
            cas.upsert_run(&StoredRun {
                run_id: rid.into(),
                repo_id: "acme/logs-edge".into(),
                base_commit: "abc".into(),
                virtual_tree_hash: "sha256:v3".into(),
                state: "FAILED".into(),
                patch_to_feedback_ms: 3,
                policy_json: r#"{"risk_level":"LOW","decision":"AUTO_MERGE","violations":[],"blast_radius_score":0.0}"#.into(),
                steps_json: steps,
                diagnostics_json: "[]".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        }

        let app = build_http_router(engine, None, None);

        // Verify security headers on /ui, /ui/runs/{id}, /ui/app.css, /ui/app.js
        for (path, expected_ct) in [
            ("/ui", "text/html; charset=utf-8"),
            ("/ui/runs/r-ui-1", "text/html; charset=utf-8"),
            ("/ui/app.css", "text/css; charset=utf-8"),
            ("/ui/app.js", "text/javascript; charset=utf-8"),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header("authorization", "Bearer tok-ui")
                        .header("host", "127.0.0.1:8080")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let h = resp.headers();
            assert_eq!(h.get(CONTENT_TYPE).unwrap(), expected_ct);
            assert_eq!(h.get("content-security-policy").unwrap(), UI_CSP);
            assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
            assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");
            assert_eq!(
                h.get("cross-origin-resource-policy").unwrap(),
                "same-origin"
            );
            assert_eq!(h.get("cross-origin-opener-policy").unwrap(), "same-origin");
            assert_eq!(
                h.get("permissions-policy").unwrap(),
                "camera=(), geolocation=(), microphone=()"
            );
            assert_eq!(h.get(CACHE_CONTROL).unwrap(), "no-store");
        }

        // Content negotiation on /runs/{id}
        let html_resp = app
            .clone()
            .oneshot(
                Request::get("/runs/r-ui-1")
                    .header("authorization", "Bearer tok-ui")
                    .header("host", "127.0.0.1:8080")
                    .header("accept", "text/html,application/xhtml+xml")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_resp.status(), StatusCode::OK);
        assert_eq!(
            html_resp.headers().get(CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(html_resp.headers().get(VARY).unwrap(), "Accept");

        let html_missing = app
            .clone()
            .oneshot(
                Request::get("/runs/missing")
                    .header("authorization", "Bearer tok-ui")
                    .header("host", "127.0.0.1:8080")
                    .header("accept", "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            html_missing.headers().get(CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );

        let json_resp = app
            .clone()
            .oneshot(
                Request::get("/runs/r-ui-1")
                    .header("authorization", "Bearer tok-ui")
                    .header("host", "127.0.0.1:8080")
                    .header("accept", "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(json_resp.status(), StatusCode::OK);
        assert_eq!(json_resp.headers().get(VARY).unwrap(), "Accept");
        assert!(
            json_resp
                .headers()
                .get(CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/json")
        );

        // GET /runs filtering
        let list_resp = app
            .clone()
            .oneshot(
                Request::get("/runs?repo_id=acme/web&state=failed&limit=10")
                    .header("authorization", "Bearer tok-ui")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let runs = list_json["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0]["run_id"], "r-ui-1");

        // GET /runs bad query
        let bad_runs = app
            .clone()
            .oneshot(
                Request::get("/runs?limit=notanumber")
                    .header("authorization", "Bearer tok-ui")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_runs.status(), StatusCode::BAD_REQUEST);

        // GET /runs/{id}/logs defaults to first failing step, redacts secret, and honors tail_bytes
        let log_resp = app
            .clone()
            .oneshot(
                Request::get("/runs/r-ui-1/logs?tail_bytes=28")
                    .header("authorization", "Bearer tok-ui")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(log_resp.status(), StatusCode::OK);
        let log_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(log_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(log_json["step_id"], "test");
        assert_eq!(log_json["exit_code"], 1);
        assert_eq!(log_json["truncated"], true);
        let log_str = log_json["log"].as_str().unwrap();
        assert!(!log_str.contains(&fake_secret));
        assert!(log_str.ends_with("last-err-line"));

        // Explicit step=lint returns passing step log
        let lint_resp = app
            .clone()
            .oneshot(
                Request::get("/runs/r-ui-1/logs?step=lint")
                    .header("authorization", "Bearer tok-ui")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lint_resp.status(), StatusCode::OK);
        let lint_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(lint_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(lint_json["step_id"], "lint");
        assert_eq!(lint_json["truncated"], false);
        assert_eq!(lint_json["log"], "build ok");

        // Default step selection triggers on either state == "FAILED" (with exit 0) OR exit_code != 0 (with non-FAILED state).
        for (rid, expected_log) in [
            ("r-ui-state-fail", "state-only-fail"),
            ("r-ui-exit-fail", "exit-only-fail"),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::get(format!("/runs/{rid}/logs"))
                        .header("authorization", "Bearer tok-ui")
                        .header("host", "127.0.0.1:8080")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{rid}");
            let j: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(r.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(j["step_id"], "target", "{rid}");
            assert_eq!(j["log"], expected_log, "{rid}");
        }

        // Missing run, missing step, empty-steps run -> 404
        for p in [
            "/runs/missing/logs",
            "/runs/r-ui-1/logs?step=nope",
            "/runs/r-ui-empty/logs",
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::get(p)
                        .header("authorization", "Bearer tok-ui")
                        .header("host", "127.0.0.1:8080")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{p}");
        }

        // Bad query on /logs -> 400
        let bad_logs = app
            .oneshot(
                Request::get("/runs/r-ui-1/logs?tail_bytes=abc")
                    .header("authorization", "Bearer tok-ui")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_logs.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn issue_337_ui_logs_prioritizes_blocking_over_advisory_failures() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let adv_hash = cas.put_blob(b"adv-log").await.unwrap();
        let blk_hash = cas.put_blob(b"blk-log").await.unwrap();
        let prep_hash = cas.put_blob(b"prep-log").await.unwrap();
        let mk_run = |run_id: &str, steps: serde_json::Value| {
            StoredRun {
            run_id: run_id.into(),
            repo_id: "acme/app".into(),
            base_commit: "abc".into(),
            virtual_tree_hash: "def".into(),
            state: "FAILED".into(),
            patch_to_feedback_ms: 10,
            policy_json: r#"{"risk_level":"LOW","decision":"ALLOW","violations":[],"blast_radius_score":0.1}"#.into(),
            steps_json: steps.to_string(),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: "sha256:p".into(),
            provenance_bundle_cas_hash: String::new(),
            actor_json: r#"{"kind":"HUMAN","identity":"dev"}"#.into(),
            actor_id: "dev".into(),
            actor_kind: "HUMAN".into(),
            model_name: None,
            session_id: None,
            attempt_number: 1,
            tokens_saved: 0,
            compute_vcpu_ms: 10,
            cache_hits_exact: 0,
            cache_hits_ast: 0,
            cache_misses: 1,
            eval_verdicts_json: "[]".into(),
        }
        };
        cas.upsert_run(&mk_run(
            "r-adv-and-blk",
            serde_json::json!([
                {
                    "step_id": "adv",
                    "state": "ADVISORY_FAILED",
                    "advisory": true,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 2,
                    "flaky_detected": false,
                    "raw_log_cas_hash": adv_hash
                },
                {
                    "step_id": "blk",
                    "state": "FAILED",
                    "advisory": false,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 1,
                    "flaky_detected": false,
                    "raw_log_cas_hash": blk_hash
                }
            ]),
        ))
        .await
        .unwrap();
        cas.upsert_run(&mk_run(
            "r-adv-only",
            serde_json::json!([
                {
                    "step_id": "adv",
                    "state": "ADVISORY_FAILED",
                    "advisory": true,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 2,
                    "flaky_detected": false,
                    "raw_log_cas_hash": adv_hash
                }
            ]),
        ))
        .await
        .unwrap();
        cas.upsert_run(&mk_run(
            "r-adv-before-blk-state-only",
            serde_json::json!([
                {
                    "step_id": "adv",
                    "state": "ADVISORY_FAILED",
                    "advisory": true,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 2,
                    "flaky_detected": false,
                    "raw_log_cas_hash": adv_hash
                },
                {
                    "step_id": "blk",
                    "state": "FAILED",
                    "advisory": false,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 0,
                    "flaky_detected": false,
                    "raw_log_cas_hash": blk_hash
                }
            ]),
        ))
        .await
        .unwrap();
        cas.upsert_run(&mk_run(
            "r-adv-before-blk-exit-only",
            serde_json::json!([
                {
                    "step_id": "adv",
                    "state": "ADVISORY_FAILED",
                    "advisory": true,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 2,
                    "flaky_detected": false,
                    "raw_log_cas_hash": adv_hash
                },
                {
                    "step_id": "blk",
                    "state": "CANCELLED",
                    "advisory": false,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 1,
                    "flaky_detected": false,
                    "raw_log_cas_hash": blk_hash
                }
            ]),
        ))
        .await
        .unwrap();
        cas.upsert_run(&mk_run(
            "r-prep-then-adv-state",
            serde_json::json!([
                {
                    "step_id": "prep",
                    "state": "PASSED",
                    "advisory": false,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 0,
                    "flaky_detected": false,
                    "raw_log_cas_hash": prep_hash
                },
                {
                    "step_id": "adv",
                    "state": "ADVISORY_FAILED",
                    "advisory": true,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 0,
                    "flaky_detected": false,
                    "raw_log_cas_hash": adv_hash
                }
            ]),
        ))
        .await
        .unwrap();
        cas.upsert_run(&mk_run(
            "r-prep-then-adv-exit",
            serde_json::json!([
                {
                    "step_id": "prep",
                    "state": "PASSED",
                    "advisory": false,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 0,
                    "flaky_detected": false,
                    "raw_log_cas_hash": prep_hash
                },
                {
                    "step_id": "adv",
                    "state": "PASSED",
                    "advisory": true,
                    "cache_hit": "NONE",
                    "duration_ms": 5,
                    "exit_code": 2,
                    "flaky_detected": false,
                    "raw_log_cas_hash": adv_hash
                }
            ]),
        ))
        .await
        .unwrap();

        let app = build_http_router(engine, None, None);
        for (rid, want_step, want_adv, want_log) in [
            ("r-adv-and-blk", "blk", false, "blk-log"),
            ("r-adv-only", "adv", true, "adv-log"),
            ("r-adv-before-blk-state-only", "blk", false, "blk-log"),
            ("r-adv-before-blk-exit-only", "blk", false, "blk-log"),
            ("r-prep-then-adv-state", "adv", true, "adv-log"),
            ("r-prep-then-adv-exit", "adv", true, "adv-log"),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::get(format!("/runs/{rid}/logs"))
                        .header("authorization", "Bearer tok-ui")
                        .header("host", "127.0.0.1:8080")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{rid}");
            let j: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(r.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(j["step_id"], want_step, "{rid}");
            assert_eq!(j["advisory"], want_adv, "{rid}");
            assert_eq!(j["log"], want_log, "{rid}");
        }
    }

    #[tokio::test]
    async fn issue_364_ui_auth_oracle_free_html_and_asset_hardening() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok-364".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        cas.upsert_run(&StoredRun {
            run_id: "r-ui-1".into(),
            repo_id: "acme/web".into(),
            base_commit: "deadbeef".into(),
            virtual_tree_hash: "sha256:v".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 10,
            policy_json: r#"{"risk_level":"LOW","decision":"AUTO_MERGE","violations":[],"blast_radius_score":0.1}"#.into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            actor_id: "dev".into(),
            actor_kind: "HUMAN".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        let app = build_http_router(engine, None, None);

        // Unauthenticated HTML GET /runs/{id} must return identical 200 static shell for existing and missing IDs.
        let r_exists = app
            .clone()
            .oneshot(
                Request::get("/runs/r-ui-1")
                    .header("host", "127.0.0.1:8080")
                    .header("accept", "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let r_missing = app
            .clone()
            .oneshot(
                Request::get("/runs/r-does-not-exist")
                    .header("host", "127.0.0.1:8080")
                    .header("accept", "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_exists.status(), StatusCode::OK);
        assert_eq!(r_missing.status(), StatusCode::OK);
        assert_eq!(r_exists.headers().get(VARY).unwrap(), "Accept");
        assert_eq!(r_missing.headers().get(VARY).unwrap(), "Accept");
        assert_eq!(
            r_exists.headers().get("content-security-policy").unwrap(),
            UI_CSP
        );
        let body_exists = axum::body::to_bytes(r_exists.into_body(), usize::MAX)
            .await
            .unwrap();
        let body_missing = axum::body::to_bytes(r_missing.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body_exists, body_missing);
        assert_eq!(body_exists.as_ref(), INDEX_HTML.as_bytes());

        // JSON requests without Bearer auth must still fail closed with 401.
        for path in ["/runs/r-ui-1", "/runs/r-does-not-exist"] {
            let r_json = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header("host", "127.0.0.1:8080")
                        .header("accept", "application/json")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r_json.status(), StatusCode::UNAUTHORIZED, "{path}");
        }

        // Missing Host and cross-origin Origin must fail with 403 on public UI guard.
        for path in ["/ui", "/runs/r-ui-1"] {
            let no_host = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header("accept", "text/html")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(no_host.status(), StatusCode::FORBIDDEN, "no Host {path}");

            let bad_origin = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header("host", "127.0.0.1:8080")
                        .header("origin", "https://evil.example")
                        .header("accept", "text/html")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                bad_origin.status(),
                StatusCode::FORBIDDEN,
                "bad Origin {path}"
            );
        }

        // Rate limiter applies to public UI shell endpoints (1 burst -> second request returns 429).
        let dir_rl = tempfile::tempdir().unwrap();
        let cas_rl = CasStore::open(dir_rl.path().join("cas")).await.unwrap();
        let audit_rl = AuditLog::open(dir_rl.path().join("audit.jsonl")).unwrap();
        let eng_rl = Arc::new(
            SumexEngine::new(
                cas_rl,
                Arc::new(LocalIsolatedRunner),
                None,
                Some("tok-rl".into()),
                audit_rl,
                None,
                SecretVault::new(),
            )
            .with_http_security(crate::engine::HttpSecurityConfig {
                strict_loopback_host: false,
                allowed_hosts: vec![],
                ui_rate_limit_per_sec: 1,
                ui_rate_limit_burst: 1,
                ..crate::engine::HttpSecurityConfig::default()
            }),
        );
        let app_rl = build_http_router(eng_rl, None, None);
        let first = app_rl
            .clone()
            .oneshot(
                Request::get("/ui")
                    .header("host", "custom.example:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let second = app_rl
            .clone()
            .oneshot(
                Request::get("/ui")
                    .header("host", "custom.example:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);

        // Authenticated control-plane routes must not be starved when /ui returns 429.
        let runs_ok = app_rl
            .clone()
            .oneshot(
                Request::get("/runs")
                    .header("host", "custom.example:8080")
                    .header("authorization", "Bearer tok-rl")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(runs_ok.status(), StatusCode::OK);

        let metrics_ok = app_rl
            .clone()
            .oneshot(
                Request::get("/metrics")
                    .header("host", "custom.example:8080")
                    .header("authorization", "Bearer tok-rl")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics_ok.status(), StatusCode::OK);

        let mcp_ok = app_rl
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("host", "custom.example:8080")
                    .header("authorization", "Bearer tok-rl")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mcp_ok.status(), StatusCode::OK);

        let run_html_rl = app_rl
            .clone()
            .oneshot(
                Request::get("/runs/run_missing")
                    .header("host", "custom.example:8080")
                    .header("accept", "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_html_rl.status(), StatusCode::TOO_MANY_REQUESTS);

        let run_json_ok = app_rl
            .oneshot(
                Request::get("/runs/run_missing")
                    .header("host", "custom.example:8080")
                    .header("authorization", "Bearer tok-rl")
                    .header("accept", "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_json_ok.status(), StatusCode::NOT_FOUND);

        // UI concurrency semaphore saturation (503) must not affect authenticated /runs/{id} JSON requests.
        let conc_dir = tempfile::tempdir().unwrap();
        let conc_cas = CasStore::open(conc_dir.path().join("cas")).await.unwrap();
        let conc_audit = AuditLog::open(conc_dir.path().join("audit.jsonl")).unwrap();
        let conc_eng = Arc::new(SumexEngine::new(
            conc_cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok-conc".into()),
            conc_audit,
            None,
            SecretVault::new(),
        ));
        let conc_state = super::super::HttpState {
            engine: conc_eng,
            github_poller: None,
            scheduler: None,
            rate_limiter: super::super::HttpRateLimiter::new(100, 100),
            compiler_cache_rate_limiter: super::super::HttpRateLimiter::new(100, 100),
            ui_rate_limiter: super::super::HttpRateLimiter::new(100, 100),
            http_concurrency: Arc::new(tokio::sync::Semaphore::new(1)),
            ui_concurrency: Arc::new(tokio::sync::Semaphore::new(0)),
            compiler_cache_concurrency: Arc::new(tokio::sync::Semaphore::new(1)),
            sse_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            sse_idle_timeout: std::time::Duration::from_secs(5),
        };
        let conc_app = axum::Router::new()
            .route("/ui", axum::routing::get(|| async { StatusCode::OK }))
            .route(
                "/runs/{run_id}",
                axum::routing::get(|| async { StatusCode::OK }),
            )
            .layer(axum::middleware::from_fn_with_state(
                conc_state,
                super::super::ui_public_guard_middleware,
            ));
        let ui_503 = conc_app
            .clone()
            .oneshot(
                Request::get("/ui")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ui_503.status(), StatusCode::SERVICE_UNAVAILABLE);
        let run_api_ok = conc_app
            .oneshot(
                Request::get("/runs/run_1")
                    .header("host", "127.0.0.1:8080")
                    .header("authorization", "Bearer tok-conc")
                    .header("accept", "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_api_ok.status(), StatusCode::OK);

        // HTML/CSS/JS asset assertions for #364.
        assert!(INDEX_HTML.contains(r#"<form id="auth-form" class="auth-controls""#));
        assert!(!INDEX_HTML.contains(r#"role="search""#));
        for (tab_id, panel_id) in [
            ("tab-runs", "panel-runs"),
            ("tab-run-detail", "panel-run-detail"),
            ("tab-finops", "panel-finops"),
            ("tab-cluster", "panel-cluster"),
            ("tab-queue", "panel-queue"),
        ] {
            let needle = format!(r#"id="{tab_id}" aria-controls="{panel_id}""#);
            assert!(
                INDEX_HTML.contains(&needle),
                "missing aria-controls binding: {needle}"
            );
        }
        for empty_id in [
            "runs-empty",
            "steps-empty",
            "finops-empty",
            "cluster-empty",
            "queue-empty",
        ] {
            assert!(
                INDEX_HTML.contains(&format!(r#"id="{empty_id}""#)),
                "missing empty state element: {empty_id}"
            );
        }
        for needle in [
            "stopStream()",
            "history.pushState",
            "policy_evaluated",
            "diagnostics_ready",
            "decodeURIComponent",
            "s.advisory",
            "blast_radius_contributors",
            "eval_verdicts",
            "provenance_cas_hash",
            "provenance_bundle_cas_hash",
            "badge-info",
            "badge-muted",
            "badge-advisory",
            "diag-card-advisory",
        ] {
            assert!(
                APP_JS.contains(needle),
                "ui/app.js missing #364 feature needle: {needle}"
            );
        }
        for css_needle in [
            ".badge-info",
            ".badge-muted",
            ".badge-advisory",
            ".advisory-tag",
            ".diag-card-advisory",
            "--color-control-border",
            ".data-table caption",
            ".runs-table tbody th button",
        ] {
            assert!(
                APP_CSS.contains(css_needle),
                "ui/app.css missing required style rule: {css_needle}"
            );
        }
        assert!(INDEX_HTML.contains("data:image/svg+xml"));
        assert!(INDEX_HTML.contains(r#"role="region" aria-label="Step log tail output""#));
        assert!(INDEX_HTML.contains(r#"id="run-summary" class="summary-grid""#));
        assert!(
            !INDEX_HTML.contains(r#"id="run-summary" class="summary-grid" aria-live="polite""#)
        );
        for js_needle in [
            "View logs for step ",
            "Promise.allSettled",
            "clearBanner(statusBanner)",
            "effective_slots",
            "PASSED_WAITING_HEAD",
            "parseSseFrame",
            "scheduleStreamReconnect",
            "clean_stack_trace",
            "verifyAuditChain",
            "loadPoller",
            "loadScheduler",
        ] {
            assert!(
                APP_JS.contains(js_needle),
                "ui/app.js missing #407/#428/#408 needle: {js_needle}"
            );
        }
        for html_needle in [
            r#"id="theme-toggle""#,
            r#"id="auto-refresh-toggle""#,
            r#"id="dismiss-error""#,
            r#"id="tab-poller""#,
            r#"id="tab-scheduler""#,
            r#"id="tab-audit""#,
            r#"id="verify-audit-btn""#,
            r#"id="log-tail-bytes""#,
            r#"id="log-search""#,
            r#"id="log-download-btn""#,
            r#"id="finops-agent-table""#,
            r#"id="finops-compiler-cache""#,
            r#"id="runs-limit""#,
            r#"id="filter-run-id""#,
        ] {
            assert!(
                INDEX_HTML.contains(html_needle),
                "ui/index.html missing #408 element: {html_needle}"
            );
        }
    }

    #[tokio::test]
    async fn issue_408_get_run_http_exposes_persisted_actor_finops_and_cache_fields() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(LocalIsolatedRunner),
            None,
            Some("tok-408".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        cas.upsert_run(&StoredRun {
            run_id: "r-408".into(),
            repo_id: "acme/api".into(),
            base_commit: "deadbeef".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 420,
            policy_json: r#"{"risk_level":"LOW","decision":"AUTO_MERGE","violations":[],"blast_radius_score":0.1}"#.into(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            actor_id: "codex-agent".into(),
            actor_kind: "AGENT".into(),
            model_name: Some("gpt-5".into()),
            session_id: Some("sess-408".into()),
            attempt_number: 2,
            tokens_saved: 3200,
            compute_vcpu_ms: 8100,
            cache_hits_exact: 4,
            cache_hits_ast: 1,
            cache_misses: 2,
            ..Default::default()
        })
        .await
        .unwrap();

        let app = build_http_router(engine, None, None);
        let resp = app
            .oneshot(
                Request::get("/runs/r-408")
                    .header("authorization", "Bearer tok-408")
                    .header("host", "127.0.0.1:8080")
                    .header("accept", "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["actor_id"], "codex-agent");
        assert_eq!(body["actor_kind"], "AGENT");
        assert_eq!(body["model_name"], "gpt-5");
        assert_eq!(body["session_id"], "sess-408");
        assert_eq!(body["attempt_number"], 2);
        assert_eq!(body["tokens_saved"], 3200);
        assert_eq!(body["compute_vcpu_ms"], 8100);
        assert_eq!(body["cache_hits_exact"], 4);
        assert_eq!(body["cache_hits_ast"], 1);
        assert_eq!(body["cache_misses"], 2);
    }

    #[test]
    fn issue_456_embedded_ui_assets_wcag_and_race_guards() {
        for needle in [
            "copyOriginalLabels = new WeakMap()",
            r#"button.textContent = ok ? "Copied" : "Failed";"#,
            r#"let authState = "none";"#,
            "let authEpoch = 0;",
            "let runDetailAbort = null;",
            "let runDetailRequestSeq = 0;",
            "let refreshAbort = null;",
            "let refreshSeq = 0;",
            "let refreshInFlight = false;",
            "function abortRunDetailRequest()",
            "function clearRenderedTelemetry()",
            "function handleUnauthorized()",
            r#""Checking token...""#,
            r#""Token rejected""#,
            "if (streamAbort || streamTimer !== null)",
            "highlightStepFromHash(false);",
            "highlightStepFromHash(true);",
            "refreshAll({ auto: true })",
            "refreshAll({ force: true })",
            "isAbortError(",
        ] {
            assert!(
                APP_JS.contains(needle),
                "ui/app.js missing #456 guard: {needle}"
            );
        }

        let (_, tablist_rest) = APP_CSS
            .split_once("[role=\"tablist\"] {")
            .expect("[role=\"tablist\"] rule present");
        let (tablist_rule, _) = tablist_rest.split_once('}').expect("tablist rule closes");
        assert!(
            tablist_rule.contains("flex-wrap: wrap;"),
            "[role=\"tablist\"] must wrap on narrow viewports"
        );
        assert!(
            !tablist_rule.contains("overflow-x: auto;"),
            "[role=\"tablist\"] must not rely on overflow-x: auto"
        );

        let (_, failed_rest) = APP_CSS
            .split_once("button[data-failed] {")
            .expect("button[data-failed] rule present");
        let (failed_rule, _) = failed_rest.split_once('}').expect("failed rule closes");
        assert!(
            failed_rule.contains("border-style: dashed;"),
            "button[data-failed] must include non-color dashed border cue"
        );

        for css_needle in [
            "minmax(min(11.5rem, 100%), 1fr)",
            "minmax(min(16rem, 100%), 1fr)",
            "#bearer-token",
            "#log-search",
            "overflow-wrap: anywhere;",
            "min-inline-size: 0;",
            "@media (max-width: 480px)",
            "min-block-size: 2.75rem;",
        ] {
            assert!(
                APP_CSS.contains(css_needle),
                "ui/app.css missing #456 rule: {css_needle}"
            );
        }
        let mobile_idx = APP_CSS
            .find("@media (max-width: 480px)")
            .expect("mobile media query present");
        let forced_idx = APP_CSS
            .find("@media (forced-colors: active)")
            .expect("forced-colors media query present");
        assert!(
            mobile_idx < forced_idx,
            "@media (max-width: 480px) must appear before @media (forced-colors: active)"
        );
    }
}
