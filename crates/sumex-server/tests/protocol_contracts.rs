// SPDX-License-Identifier: Apache-2.0

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use sumex_core::CasStore;
use sumex_policy::{AuditLog, SecretVault};
use sumex_runner::LocalIsolatedRunner;
use sumex_server::engine::SumexEngine;
use sumex_server::github::{GitHubConfig, GitHubPoller};
use sumex_server::mcp::build_http_router;
use tokio::sync::Mutex;

#[tokio::test]
async fn mcp_2025_03_26_conformance_contract() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("data"))
        .await
        .expect("open cas");
    let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).expect("open audit");
    let token = "mcp_contract_token";
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        Some(token.to_string()),
        audit,
        None,
        SecretVault::new(),
    ));

    let app = build_http_router(engine, None, None);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mcp_url = format!("http://{addr}/mcp");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("reqwest client");

    // 1. initialize -> protocolVersion 2025-03-26, capabilities.tools, serverInfo.name
    let init_resp = client
        .post(&mcp_url)
        .bearer_auth(token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "contract-suite", "version": "1.0" }
            }
        }))
        .send()
        .await
        .expect("initialize");
    assert_eq!(init_resp.status(), reqwest::StatusCode::OK);
    let init_json: Value = init_resp.json().await.expect("init json");
    assert_eq!(init_json["jsonrpc"], "2.0");
    assert_eq!(init_json["id"], 1);
    assert_eq!(init_json["result"]["protocolVersion"], "2025-03-26");
    assert!(init_json["result"]["capabilities"]["tools"].is_object());
    assert!(
        init_json["result"]["serverInfo"]["name"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // 2. notifications/initialized without `id` -> 202 Accepted with empty body
    let notif_resp = client
        .post(&mcp_url)
        .bearer_auth(token)
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .send()
        .await
        .expect("notifications/initialized");
    assert_eq!(notif_resp.status(), reqwest::StatusCode::ACCEPTED);
    assert!(
        notif_resp.bytes().await.expect("notif body").is_empty(),
        "notifications without id must return empty body"
    );

    // 3. ping -> result: {}
    let ping_resp = client
        .post(&mcp_url)
        .bearer_auth(token)
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
        .send()
        .await
        .expect("ping");
    assert_eq!(ping_resp.status(), reqwest::StatusCode::OK);
    let ping_json: Value = ping_resp.json().await.expect("ping json");
    assert_eq!(ping_json["result"], json!({}));

    // 4. tools/list -> exact 6 tools with object inputSchema
    let list_resp = client
        .post(&mcp_url)
        .bearer_auth(token)
        .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
        .send()
        .await
        .expect("tools/list");
    assert_eq!(list_resp.status(), reqwest::StatusCode::OK);
    let list_json: Value = list_resp.json().await.expect("tools/list json");
    let tools = list_json["result"]["tools"]
        .as_array()
        .expect("tools array");
    let tool_names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "submit_patch",
            "get_run_status",
            "get_distilled_diagnostics",
            "get_finops",
            "cancel_run",
            "get_step_logs",
        ]
    );
    for t in tools {
        assert_eq!(t["inputSchema"]["type"], "object");
        assert!(t["inputSchema"]["properties"].is_object());
    }

    // 5. Malformed JSON -> 400 or JSON-RPC -32700 (never 500)
    let bad_json_resp = client
        .post(&mcp_url)
        .bearer_auth(token)
        .header("content-type", "application/json")
        .body("{not-valid-json")
        .send()
        .await
        .expect("malformed json");
    assert_ne!(
        bad_json_resp.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    let bad_status = bad_json_resp.status();
    let bad_val: Value = bad_json_resp.json().await.expect("parse error body");
    assert!(
        bad_status == reqwest::StatusCode::BAD_REQUEST || bad_val["error"]["code"] == -32700,
        "unexpected parse error response: {bad_status} {bad_val:?}"
    );

    // 6. Unknown JSON-RPC method -> -32601
    let unknown_method_resp = client
        .post(&mcp_url)
        .bearer_auth(token)
        .json(&json!({ "jsonrpc": "2.0", "id": 4, "method": "sumex/nonexistent" }))
        .send()
        .await
        .expect("unknown method");
    assert_eq!(unknown_method_resp.status(), reqwest::StatusCode::OK);
    let unknown_method_json: Value = unknown_method_resp.json().await.expect("json");
    assert_eq!(unknown_method_json["error"]["code"], -32601);

    // 7. Unknown tool -> InvalidParams (-32602) or isError: true
    let unknown_tool_resp = client
        .post(&mcp_url)
        .bearer_auth(token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "nonexistent_tool", "arguments": {} }
        }))
        .send()
        .await
        .expect("unknown tool");
    let unknown_tool_json: Value = unknown_tool_resp.json().await.expect("json");
    assert!(
        unknown_tool_json["error"]["code"] == -32602
            || unknown_tool_json["result"]["isError"] == true,
        "expected -32602 or isError=true, got {unknown_tool_json:?}"
    );

    // 8. Invalid tools/call params (arguments not an object) -> -32602
    let bad_args_resp = client
        .post(&mcp_url)
        .bearer_auth(token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "get_run_status", "arguments": "bad" }
        }))
        .send()
        .await
        .expect("bad tool args");
    let bad_args_json: Value = bad_args_resp.json().await.expect("json");
    assert_eq!(bad_args_json["error"]["code"], -32602);

    // 9. GET /mcp SSE stream -> 200 OK with text/event-stream content type
    let sse_resp = client
        .get(&mcp_url)
        .bearer_auth(token)
        .header("accept", "text/event-stream")
        .send()
        .await
        .expect("GET /mcp SSE");
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    let ctype = sse_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ctype.contains("text/event-stream"),
        "expected text/event-stream, got {ctype}"
    );

    // 10. JSON-RPC batch exceeding 32 items -> 400 Bad Request with code -32600
    let batch_33: Vec<Value> = (1..=33)
        .map(|i| json!({ "jsonrpc": "2.0", "id": i, "method": "ping" }))
        .collect();
    let batch_resp = client
        .post(&mcp_url)
        .bearer_auth(token)
        .json(&batch_33)
        .send()
        .await
        .expect("oversized batch");
    assert_eq!(batch_resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let batch_json: Value = batch_resp.json().await.expect("batch error json");
    assert_eq!(batch_json["error"]["code"], -32600);
}

#[derive(Clone)]
struct ContractGhState {
    base_url: Arc<Mutex<String>>,
    pr1_sha: String,
    pr2_sha: String,
    base_sha: String,
    contract_violated: Arc<AtomicBool>,
    contract_errors: Arc<Mutex<Vec<String>>>,
    patch_403_triggered: Arc<AtomicBool>,
    post_comment_fallback_count: Arc<AtomicUsize>,
    page2_fetched: Arc<AtomicBool>,
    check_runs_recorded: Arc<Mutex<Vec<Value>>>,
    statuses_recorded: Arc<Mutex<Vec<(String, Value)>>>,
    polls_on_pulls: Arc<AtomicUsize>,
    return_429_on_pulls: Arc<AtomicBool>,
}

async fn flag_contract_violation(st: &ContractGhState, msg: String) -> (StatusCode, Json<Value>) {
    st.contract_violated.store(true, Ordering::SeqCst);
    st.contract_errors.lock().await.push(msg.clone());
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({ "message": msg })),
    )
}

fn validate_check_run_payload(v: &Value) -> Option<String> {
    let status = v.get("status").and_then(|s| s.as_str());
    if status == Some("completed") && v.get("conclusion").and_then(|c| c.as_str()).is_none() {
        return Some("completed check-run missing conclusion".to_string());
    }
    let output = v.get("output");
    if let Some(title) = output.and_then(|o| o.get("title")).and_then(|t| t.as_str())
        && title.chars().count() > 255
    {
        return Some(format!(
            "check-run title exceeded 255 chars ({})",
            title.chars().count()
        ));
    }
    if let Some(summary) = output
        .and_then(|o| o.get("summary"))
        .and_then(|s| s.as_str())
        && summary.chars().count() > 65_535
    {
        return Some(format!(
            "check-run summary exceeded 65535 chars ({})",
            summary.chars().count()
        ));
    }
    if let Some(text) = output.and_then(|o| o.get("text")).and_then(|t| t.as_str())
        && text.chars().count() > 65_535
    {
        return Some(format!(
            "check-run text exceeded 65535 chars ({})",
            text.chars().count()
        ));
    }
    if let Some(anns) = output
        .and_then(|o| o.get("annotations"))
        .and_then(|a| a.as_array())
        && anns.len() > 50
    {
        return Some(format!(
            "check-run annotations exceeded 50 items ({})",
            anns.len()
        ));
    }
    None
}

#[tokio::test]
async fn github_rest_api_strict_contract_and_rate_limit_backoff() {
    let dir = tempfile::tempdir().expect("tempdir");
    let repos_root = dir.path().join("repos");
    let repo_dir = repos_root.join("acme/contract");
    std::fs::create_dir_all(repo_dir.join(".sumex")).expect("create .sumex");
    std::fs::create_dir_all(repo_dir.join("src")).expect("create src");

    // Step generates >65 KiB noisy logs, >255 char diagnostic line, and >55 cargo JSON diagnostics
    // to force Sumex truncation & annotation batching limits under strict GitHub API validation.
    let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "contract-check",
  steps: [step("noisy", {
    cache_policy: "disabled",
    distiller: "cargo",
    command: ["sh", "-c", "if [ -f FAIL_FLAG ]; then i=1; while [ $i -le 60 ]; do printf '{\"reason\":\"compiler-message\",\"message\":{\"code\":{\"code\":\"E0308\"},\"level\":\"error\",\"message\":\"very_long_error_%0400d\",\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":1,\"column_start\":1,\"is_primary\":true}]}}\n' $i; i=$((i+1)); done; python3 -c 'print(\"X\" * 80000)' 1>&2; exit 1; else echo ok; fi"]
  })]
});"#;
    std::fs::write(repo_dir.join(".sumex/pipeline.ts"), pipeline).expect("write pipeline");
    std::fs::write(repo_dir.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n")
        .expect("write lib.rs");

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .output()
            .expect("spawn git");
        assert!(out.status.success(), "git {args:?} failed");
    };
    let git_rev = || {
        String::from_utf8_lossy(
            &Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .expect("git rev-parse")
                .stdout,
        )
        .trim()
        .to_string()
    };

    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "ci@sumex.dev"]);
    git(&["config", "user.name", "Sumex"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "base"]);
    let base_sha = git_rev();

    git(&["checkout", "-q", "-b", "pr-noisy"]);
    std::fs::write(repo_dir.join("FAIL_FLAG"), "1\n").expect("write FAIL_FLAG");
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "noisy fail pr"]);
    let pr1_sha = git_rev();

    git(&["checkout", "-q", "-b", "pr-clean", &base_sha]);
    std::fs::write(repo_dir.join("src/clean.rs"), "pub fn c() -> u32 { 2 }\n")
        .expect("write clean");
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "clean pr page 2"]);
    let pr2_sha = git_rev();
    git(&["checkout", "-q", "main"]);

    let st = ContractGhState {
        base_url: Arc::new(Mutex::new(String::new())),
        pr1_sha: pr1_sha.clone(),
        pr2_sha: pr2_sha.clone(),
        base_sha: base_sha.clone(),
        contract_violated: Arc::new(AtomicBool::new(false)),
        contract_errors: Arc::new(Mutex::new(vec![])),
        patch_403_triggered: Arc::new(AtomicBool::new(false)),
        post_comment_fallback_count: Arc::new(AtomicUsize::new(0)),
        page2_fetched: Arc::new(AtomicBool::new(false)),
        check_runs_recorded: Arc::new(Mutex::new(vec![])),
        statuses_recorded: Arc::new(Mutex::new(vec![])),
        polls_on_pulls: Arc::new(AtomicUsize::new(0)),
        return_429_on_pulls: Arc::new(AtomicBool::new(false)),
    };

    let app = Router::new()
        .route(
            "/user",
            get(|| async { Json(json!({ "login": "sumex-bot" })) }),
        )
        .route(
            "/repos/acme/contract/pulls",
            get(
                |State(s): State<ContractGhState>,
                 Query(params): Query<HashMap<String, String>>,
                 headers: HeaderMap| async move {
                    s.polls_on_pulls.fetch_add(1, Ordering::SeqCst);
                    if s.return_429_on_pulls.load(Ordering::SeqCst) {
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert("retry-after", HeaderValue::from_static("5"));
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            hdrs,
                            Json(json!({ "message": "rate limit exceeded" })),
                        )
                            .into_response();
                    }
                    let page = params.get("page").map(String::as_str).unwrap_or("1");
                    if page == "1"
                        && headers
                            .get("if-none-match")
                            .and_then(|v| v.to_str().ok())
                            == Some("\"etag-pulls-v1\"")
                    {
                        return (StatusCode::NOT_MODIFIED, HeaderMap::new()).into_response();
                    }
                    if page == "2" {
                        s.page2_fetched.store(true, Ordering::SeqCst);
                        return (
                            StatusCode::OK,
                            Json(json!([{
                                "number": 2,
                                "title": "Clean PR page 2",
                                "head": { "sha": s.pr2_sha, "ref": "pr-clean", "repo": { "full_name": "acme/contract" } },
                                "base": { "sha": s.base_sha, "ref": "main", "repo": { "full_name": "acme/contract" } },
                                "user": { "login": "fike", "type": "User" }
                            }])),
                        )
                            .into_response();
                    }
                    let base = s.base_url.lock().await.clone();
                    let next_link = format!("<{base}/repos/acme/contract/pulls?page=2>; rel=\"next\"");
                    let mut hdrs = HeaderMap::new();
                    hdrs.insert("etag", HeaderValue::from_static("\"etag-pulls-v1\""));
                    hdrs.insert(
                        "link",
                        HeaderValue::from_str(&next_link).expect("valid link header"),
                    );
                    (
                        StatusCode::OK,
                        hdrs,
                        Json(json!([{
                            "number": 1,
                            "title": "Noisy fail PR",
                            "head": { "sha": s.pr1_sha, "ref": "pr-noisy", "repo": { "full_name": "acme/contract" } },
                            "base": { "sha": s.base_sha, "ref": "main", "repo": { "full_name": "acme/contract" } },
                            "user": { "login": "fike", "type": "User" }
                        }])),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/repos/acme/contract/check-runs",
            post(|State(s): State<ContractGhState>, Json(v): Json<Value>| async move {
                if let Some(err) = validate_check_run_payload(&v) {
                    return flag_contract_violation(&s, err).await.into_response();
                }
                s.check_runs_recorded.lock().await.push(v);
                (
                    StatusCode::CREATED,
                    Json(json!({ "id": 601, "html_url": "https://github.com/acme/contract/runs/601" })),
                )
                    .into_response()
            }),
        )
        .route(
            "/repos/acme/contract/check-runs/{id}",
            patch(|State(s): State<ContractGhState>, Json(v): Json<Value>| async move {
                if let Some(err) = validate_check_run_payload(&v) {
                    return flag_contract_violation(&s, err).await.into_response();
                }
                s.check_runs_recorded.lock().await.push(v);
                (
                    StatusCode::OK,
                    Json(json!({ "id": 601, "html_url": "https://github.com/acme/contract/runs/601" })),
                )
                    .into_response()
            }),
        )
        .route(
            "/repos/acme/contract/statuses/{sha}",
            post(
                |State(s): State<ContractGhState>,
                 Path(sha): Path<String>,
                 Json(v): Json<Value>| async move {
                    let state = v["state"].as_str().unwrap_or("");
                    if !matches!(state, "error" | "failure" | "pending" | "success") {
                        return flag_contract_violation(&s, format!("invalid status state: {state}"))
                            .await
                            .into_response();
                    }
                    if let Some(desc) = v["description"].as_str()
                        && desc.chars().count() > 140
                    {
                        return flag_contract_violation(
                            &s,
                            format!("status description > 140 chars ({})", desc.chars().count()),
                        )
                        .await
                        .into_response();
                    }
                    s.statuses_recorded.lock().await.push((sha, v));
                    (StatusCode::CREATED, Json(json!({ "id": 1 }))).into_response()
                },
            ),
        )
        .route(
            "/repos/acme/contract/issues/{pr}/comments",
            get(|Path(pr): Path<u64>| async move {
                if pr == 1 {
                    // Existing sticky comment authored by authenticated PAT user triggers PATCH -> 403 -> POST fallback
                    Json(json!([{
                        "id": 77,
                        "body": "<!-- sumex-ci-evidence -->\nold comment",
                        "user": { "login": "sumex-bot", "type": "User" }
                    }]))
                } else {
                    Json(json!([]))
                }
            })
            .post(|State(s): State<ContractGhState>, Json(v): Json<Value>| async move {
                if let Some(body) = v["body"].as_str()
                    && body.chars().count() > 65_536
                {
                    return flag_contract_violation(
                        &s,
                        format!("comment body > 65536 chars ({})", body.chars().count()),
                    )
                    .await
                    .into_response();
                }
                s.post_comment_fallback_count.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": 88,
                        "html_url": "https://github.com/acme/contract/pull/1#issuecomment-88"
                    })),
                )
                    .into_response()
            }),
        )
        .route(
            "/repos/acme/contract/issues/comments/{id}",
            patch(|State(s): State<ContractGhState>, Json(v): Json<Value>| async move {
                if let Some(body) = v["body"].as_str()
                    && body.chars().count() > 65_536
                {
                    return flag_contract_violation(
                        &s,
                        format!("patch comment body > 65536 chars ({})", body.chars().count()),
                    )
                    .await
                    .into_response();
                }
                s.patch_403_triggered.store(true, Ordering::SeqCst);
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "message": "Resource not accessible by integration" })),
                )
                    .into_response()
            }),
        )
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");
    *st.base_url.lock().await = base_url.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cas = CasStore::open(dir.path().join("data"))
        .await
        .expect("open cas");
    let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).expect("open audit");
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        None,
        audit,
        None,
        SecretVault::new(),
    ));
    let poller = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/contract".into()],
            token: Some("pat_contract".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: base_url.clone(),
            git_clone_base_url: repos_root.to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine.clone(),
    );

    // 1. Poll 1: multi-page Link pagination, noisy PR #1 truncation & 403 PATCH->POST fallback
    poller.poll_repo("acme/contract").await.expect("poll 1");
    assert!(
        !st.contract_violated.load(Ordering::SeqCst),
        "strict GitHub API contract violations: {:?}",
        *st.contract_errors.lock().await
    );
    assert!(
        st.page2_fetched.load(Ordering::SeqCst),
        "expected Link rel=\"next\" page 2 to be fetched"
    );
    assert!(
        st.patch_403_triggered.load(Ordering::SeqCst),
        "expected existing sticky comment PATCH to hit 403"
    );
    assert!(
        st.post_comment_fallback_count.load(Ordering::SeqCst) >= 2,
        "expected POST comment fallback for PR #1 plus new comment on PR #2"
    );

    // 2. Poll 2: ETag `If-None-Match` -> 304 Not Modified hit
    poller.poll_repo("acme/contract").await.expect("poll 2");
    assert!(
        poller.telemetry.read().await.not_modified_304_hits >= 1,
        "expected 304 Not Modified ETag cache hit"
    );

    // 3. Poll 3 on a fresh poller: 429 Too Many Requests with Retry-After -> backoff skips poll 4
    st.return_429_on_pulls.store(true, Ordering::SeqCst);
    let poller_rl = GitHubPoller::new(
        GitHubConfig {
            repos: vec!["acme/contract".into()],
            token: Some("pat_contract".into()),
            app_auth: None,
            poll_interval_secs: 60,
            api_base_url: base_url,
            git_clone_base_url: repos_root.to_string_lossy().to_string(),
            mirrors_dir: dir.path().join("mirrors2"),
            state_path: None,
            seed_initial_refs: false,
            dry_run_status: false,
        },
        engine,
    );
    let calls_before = st.polls_on_pulls.load(Ordering::SeqCst);
    let err = poller_rl
        .poll_repo("acme/contract")
        .await
        .expect_err("expected 429 error");
    assert!(err.to_string().contains("429"), "unexpected err: {err}");
    assert!(
        poller_rl.telemetry.read().await.rate_limit_until_unix_ms > 0,
        "expected rate_limit_until_unix_ms to be set"
    );
    let calls_after_429 = st.polls_on_pulls.load(Ordering::SeqCst);
    assert_eq!(calls_after_429, calls_before + 1);

    // Immediate next poll must skip HTTP calls while backoff is active.
    poller_rl
        .poll_repo("acme/contract")
        .await
        .expect("backoff poll skipped cleanly");
    assert_eq!(st.polls_on_pulls.load(Ordering::SeqCst), calls_after_429);
}

#[tokio::test]
async fn issue_165_red_mcp_max_diagnostics_error_redaction_and_queued_sse_guard() {
    use sumex_server::engine::pb;
    use sumex_server::grpc::ControlPlaneService;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::Request;

    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("data"))
        .await
        .expect("open cas");
    let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).expect("open audit");
    let secret_tok = format!("mcp_sec_{}", "x".repeat(20));
    let mut vault = SecretVault::new();
    vault.insert("SECRET_KEY", &secret_tok);

    let auth_tok = "contract_tok_165";
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        Some(auth_tok.to_string()),
        audit,
        None,
        vault,
    ));

    // Seed a stale QUEUED row in SQLite with no live channel in engine.events.
    let stale_policy_json = serde_json::to_string(&sumex_policy::PolicyEvaluation {
        risk_level: sumex_policy::RiskLevel::Low,
        decision: sumex_policy::PolicyDecision::Allow,
        violations: vec![],
        blast_radius_score: 0.0,
        blast_radius_contributors: vec![],
    })
    .expect("serialize policy");
    engine
        .cas
        .upsert_run(&sumex_core::StoredRun {
            run_id: "run_stale_queued".into(),
            repo_id: "mem".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: String::new(),
            state: "QUEUED".into(),
            patch_to_feedback_ms: 0,
            policy_json: stale_policy_json,
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            ..Default::default()
        })
        .await
        .expect("seed queued row");

    let app = build_http_router(engine.clone(), None, None);
    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    tokio::spawn(async move {
        let _ = axum::serve(http_listener, app).await;
    });

    let cp_svc = ControlPlaneService::new(engine);
    let grpc_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind grpc");
    let grpc_addr = grpc_listener.local_addr().expect("grpc addr");
    tokio::spawn(async move {
        let incoming = TcpListenerStream::new(grpc_listener);
        let _ = tonic::transport::Server::builder()
            .add_service(pb::control_plane_server::ControlPlaneServer::new(cp_svc))
            .serve_with_incoming(incoming)
            .await;
    });

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("reqwest client");
    let base_http = format!("http://{http_addr}");
    let mcp_url = format!("{base_http}/mcp");

    // 1. /healthz and MCP initialize return dynamic package version.
    let hz: Value = client
        .get(format!("{base_http}/healthz"))
        .send()
        .await
        .expect("healthz")
        .json()
        .await
        .expect("healthz json");
    assert_eq!(hz["version"], env!("CARGO_PKG_VERSION"));

    // 2. GET /runs/{queued_run_id}/events must NEVER emit premature `run_completed` with "QUEUED".
    let queued_sse = client
        .get(format!("{base_http}/runs/run_stale_queued/events"))
        .bearer_auth(auth_tok)
        .send()
        .await
        .expect("queued sse");
    assert_ne!(queued_sse.status(), reqwest::StatusCode::OK);
    let queued_body = queued_sse.text().await.unwrap_or_default();
    assert!(!queued_body.contains("QUEUED"));

    // 3. Submit a failing pipeline producing 4 cargo diagnostics, then verify `max_diagnostics`.
    let fail_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "multi-diag",
  steps: [step("lint", {
    cache_policy: "disabled",
    distiller: "cargo",
    command: ["sh", "-c", "i=1; while [ $i -le 4 ]; do printf '{\"reason\":\"compiler-message\",\"message\":{\"code\":{\"code\":\"E0308\"},\"level\":\"error\",\"message\":\"diag_%d\",\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":1,\"column_start\":1,\"is_primary\":true}]}}\n' $i; i=$((i+1)); done; exit 1"]
  })]
});"#;
    let sub_resp: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem",
                    "base_commit": "HEAD",
                    "unified_diff": "",
                    "extra_files": [{
                        "path": ".sumex/pipeline.ts",
                        "op": "upsert",
                        "content_utf8": fail_pipeline
                    }]
                }
            }
        }))
        .send()
        .await
        .expect("submit failing patch")
        .json()
        .await
        .expect("json");
    let run_id = sub_resp["result"]["structuredContent"]["run_id"]
        .as_str()
        .expect("run_id")
        .to_string();

    let diag_capped: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "get_distilled_diagnostics",
                "arguments": { "run_id": run_id, "max_diagnostics": 2 }
            }
        }))
        .send()
        .await
        .expect("get_distilled_diagnostics")
        .json()
        .await
        .expect("json");
    let d_arr = diag_capped["result"]["structuredContent"]["diagnostics"]
        .as_array()
        .expect("diagnostics array");
    assert_eq!(d_arr.len(), 1);
    assert_eq!(
        d_arr[0]["diagnostics"].as_array().unwrap().len(),
        2,
        "max_diagnostics=2 must truncate returned diagnostics to 2"
    );
    assert_eq!(d_arr[0]["truncated_count"], 2);

    let diag_zero: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "get_distilled_diagnostics",
                "arguments": { "run_id": run_id, "max_diagnostics": 0 }
            }
        }))
        .send()
        .await
        .expect("get_distilled_diagnostics 0")
        .json()
        .await
        .expect("json");
    assert!(
        diag_zero["result"]["structuredContent"]["diagnostics"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let diag_neg: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "get_distilled_diagnostics",
                "arguments": { "run_id": run_id, "max_diagnostics": -1 }
            }
        }))
        .send()
        .await
        .expect("get_distilled_diagnostics -1")
        .json()
        .await
        .expect("json");
    assert_eq!(diag_neg["error"]["code"], -32602);

    // 4. Execution errors containing vaulted secrets must be redacted in MCP and gRPC.
    let ok_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ok-p",
  steps: [step("ok", { command: ["true"] })]
});"#;
    let secret_target = format!("missing_{secret_tok}");
    let mcp_err_resp: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem",
                    "base_commit": "HEAD",
                    "unified_diff": "",
                    "target_steps": [secret_target],
                    "extra_files": [{
                        "path": ".sumex/pipeline.ts",
                        "op": "upsert",
                        "content_utf8": ok_pipeline
                    }]
                }
            }
        }))
        .send()
        .await
        .expect("mcp err")
        .json()
        .await
        .expect("json");
    let mcp_err_txt = mcp_err_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("error text");
    assert!(
        !mcp_err_txt.contains(&secret_tok),
        "MCP execution error leaked raw secret: {mcp_err_txt}"
    );

    let mut cp_c =
        pb::control_plane_client::ControlPlaneClient::connect(format!("http://{grpc_addr}"))
            .await
            .expect("connect cp");
    let mut g_err_req = Request::new(pb::SubmitPatchRequest {
        repo_id: "mem".into(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![pb::FileDelta {
            path: ".sumex/pipeline.ts".into(),
            op: pb::file_delta::Op::Upsert as i32,
            content: ok_pipeline.as_bytes().to_vec(),
            mode: 0o100644,
        }],
        actor: None,
        target_steps: vec![secret_target],
        stage: "pre_pr".into(),
        speculative_queue: false,
        wait_for_completion: true,
    });
    g_err_req.metadata_mut().insert(
        "authorization",
        format!("Bearer {auth_tok}").parse().unwrap(),
    );
    let g_err = cp_c.submit_patch(g_err_req).await.unwrap_err();
    assert!(
        !g_err.message().contains(&secret_tok),
        "gRPC error leaked raw secret: {}",
        g_err.message()
    );

    // 5. Async gRPC submit_patch immediately followed by HTTP SSE /runs/{id}/events receives PASSED, never QUEUED.
    let slow_ok = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "async-sse",
  steps: [step("ok", { cache_policy: "disabled", command: ["sleep", "0.08"] })]
});"#;
    let mut g_async_req = Request::new(pb::SubmitPatchRequest {
        repo_id: "mem".into(),
        base_commit: "HEAD".into(),
        unified_diff: String::new(),
        extra_files: vec![pb::FileDelta {
            path: ".sumex/pipeline.ts".into(),
            op: pb::file_delta::Op::Upsert as i32,
            content: slow_ok.as_bytes().to_vec(),
            mode: 0o100644,
        }],
        actor: None,
        target_steps: vec![],
        stage: "pre_pr".into(),
        speculative_queue: false,
        wait_for_completion: false,
    });
    g_async_req.metadata_mut().insert(
        "authorization",
        format!("Bearer {auth_tok}").parse().unwrap(),
    );
    let async_resp = cp_c.submit_patch(g_async_req).await.unwrap().into_inner();
    assert_eq!(async_resp.state, pb::RunState::Queued as i32);

    let live_sse = client
        .get(format!("{base_http}/runs/{}/events", async_resp.run_id))
        .bearer_auth(auth_tok)
        .send()
        .await
        .expect("live sse");
    assert_eq!(live_sse.status(), reqwest::StatusCode::OK);
    let live_body = live_sse.text().await.expect("live sse body");
    assert!(
        live_body.contains("event: run_completed") && live_body.contains("\"state\":\"PASSED\""),
        "expected terminal PASSED event, got:\n{live_body}"
    );
    assert!(
        !live_body.contains("\"state\":\"QUEUED\""),
        "SSE stream emitted premature QUEUED run_completed:\n{live_body}"
    );
}

#[tokio::test]
async fn issue_68_mcp_honors_high_max_diagnostics_max_tokens_and_tree_sitter_ast_context() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("data"))
        .await
        .expect("open cas");
    let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).expect("open audit");
    let auth_tok = "contract_tok_68";
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        Some(auth_tok.to_string()),
        audit,
        None,
        SecretVault::new(),
    ));
    let app = build_http_router(engine, None, None);
    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    tokio::spawn(async move {
        let _ = axum::serve(http_listener, app).await;
    });
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("reqwest client");
    let mcp_url = format!("http://{http_addr}/mcp");

    // 1. tools/list advertises max_tokens on get_distilled_diagnostics.
    let list_resp: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }))
        .send()
        .await
        .expect("tools/list")
        .json()
        .await
        .expect("json");
    let diag_tool = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .find(|t| t["name"] == "get_distilled_diagnostics")
        .expect("get_distilled_diagnostics tool");
    assert_eq!(
        diag_tool["inputSchema"]["properties"]["max_tokens"]["type"],
        "integer"
    );
    assert_eq!(
        diag_tool["inputSchema"]["properties"]["max_tokens"]["minimum"],
        0
    );

    // 2. Submit a failing pipeline emitting 14 diagnostics referencing src/lib.rs line 3.
    let fail_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "many-diag",
  steps: [step("lint", {
    cache_policy: "disabled",
    distiller: "cargo",
    command: ["sh", "-c", "i=1; while [ $i -le 14 ]; do printf '{\"reason\":\"compiler-message\",\"message\":{\"code\":{\"code\":\"E0308\"},\"level\":\"error\",\"message\":\"diagnostic_number_%02d_padding_for_budget\",\"spans\":[{\"file_name\":\"src/lib.rs\",\"line_start\":3,\"column_start\":5,\"is_primary\":true}]}}\n' $i; i=$((i+1)); done; exit 1"]
  })]
});"#;
    let rust_src = "pub(crate) fn outer() {\n    fn inner() {}\n    let y = 1;\n}\n";
    let sub_resp: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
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
                        { "path": ".sumex/pipeline.ts", "op": "upsert", "content_utf8": fail_pipeline },
                        { "path": "src/lib.rs", "op": "upsert", "content_utf8": rust_src }
                    ]
                }
            }
        }))
        .send()
        .await
        .expect("submit_patch")
        .json()
        .await
        .expect("json");
    let run_id = sub_resp["result"]["structuredContent"]["run_id"]
        .as_str()
        .expect("run_id")
        .to_string();

    let call_diag = |id: u64, args: Value| {
        let client = client.clone();
        let mcp_url = mcp_url.clone();
        async move {
            client
                .post(&mcp_url)
                .bearer_auth(auth_tok)
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": "get_distilled_diagnostics", "arguments": args }
                }))
                .send()
                .await
                .expect("call get_distilled_diagnostics")
                .json::<Value>()
                .await
                .expect("json")
        }
    };

    // Default cap is 10 (truncated_count == 4).
    let def_resp = call_diag(3, json!({ "run_id": run_id })).await;
    let def_arr = def_resp["result"]["structuredContent"]["diagnostics"]
        .as_array()
        .expect("diagnostics");
    assert_eq!(def_arr[0]["diagnostics"].as_array().unwrap().len(), 10);
    assert_eq!(def_arr[0]["truncated_count"], 4);
    assert_eq!(
        def_arr[0]["diagnostics"][0]["ast_context"]["enclosing_symbol"],
        "pub(crate) fn outer()"
    );

    // max_diagnostics=12 returns 12 diagnostics (proving storage cap > 10).
    let hi_resp = call_diag(4, json!({ "run_id": run_id, "max_diagnostics": 12 })).await;
    let hi_arr = hi_resp["result"]["structuredContent"]["diagnostics"]
        .as_array()
        .expect("diagnostics");
    assert_eq!(hi_arr[0]["diagnostics"].as_array().unwrap().len(), 12);
    assert_eq!(hi_arr[0]["truncated_count"], 2);

    // max_tokens=180 trims serialized diagnostics array within approximate token budget.
    let tok_resp = call_diag(
        5,
        json!({ "run_id": run_id, "max_diagnostics": 14, "max_tokens": 180 }),
    )
    .await;
    let tok_arr = &tok_resp["result"]["structuredContent"]["diagnostics"];
    let tok_len = serde_json::to_string(tok_arr).unwrap().len();
    assert!(
        sumex_distill::estimate_tokens(tok_len) <= 180,
        "expected <= 180 tokens, got bytes={tok_len}"
    );
    assert!(
        tok_arr[0]["truncated_count"].as_u64().unwrap() > 0,
        "expected truncated_count > 0 under max_tokens=180"
    );

    // max_tokens=0 returns empty diagnostics; negative max_tokens returns -32602.
    let zero_resp = call_diag(6, json!({ "run_id": run_id, "max_tokens": 0 })).await;
    assert!(
        zero_resp["result"]["structuredContent"]["diagnostics"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let neg_resp = call_diag(7, json!({ "run_id": run_id, "max_tokens": -1 })).await;
    assert_eq!(neg_resp["error"]["code"], -32602);
}

#[tokio::test]
async fn issue_301_mcp_async_progress_cancel_and_step_logs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("data"))
        .await
        .expect("open cas");
    let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).expect("open audit");
    let auth_tok = "tok-301-mcp";
    let secret_tok = "sumex-vault-secret-301-opaque".to_string();
    let mut vault = SecretVault::new();
    vault.insert("CUSTOM_SECRET", secret_tok.clone());
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        Some(auth_tok.to_string()),
        audit,
        None,
        vault,
    ));

    let app = build_http_router(engine.clone(), None, None);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let mcp_url = format!("http://{addr}/mcp");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("client");

    let log_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mcp-301-logs",
  steps: [
    step("emit", {
      command: ["sh", "-c", "printf 'line1\\nline2\\nsecret=" + "PLACEHOLDER" + "\\n'"]
    })
  ]
});"#
        .replace("PLACEHOLDER", &secret_tok);

    // 1. Async submit_patch (wait_for_completion: false) returns QUEUED + events_url.
    let async_resp: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem",
                    "base_commit": "HEAD",
                    "unified_diff": "",
                    "wait_for_completion": false,
                    "extra_files": [
                        { "path": ".sumex/pipeline.ts", "op": "upsert", "content_utf8": log_pipeline }
                    ]
                }
            }
        }))
        .send()
        .await
        .expect("async submit_patch")
        .json()
        .await
        .expect("json");
    let async_sc = &async_resp["result"]["structuredContent"];
    assert_eq!(async_sc["state"], "QUEUED");
    let async_run_id = async_sc["run_id"].as_str().expect("run_id").to_string();
    assert_eq!(
        async_sc["events_url"],
        format!("/runs/{async_run_id}/events")
    );
    assert_eq!(async_sc["steps"], json!([]));
    assert_eq!(async_sc["diagnostics_available"], false);
    assert_eq!(async_sc["inline_diagnostics"], json!([]));
    assert!(
        engine
            .drain_async_runs(std::time::Duration::from_secs(5))
            .await
    );
    let async_done = engine.get_run(&async_run_id).await.unwrap().unwrap();
    assert_eq!(async_done.state, "PASSED", "policy={:?}", async_done.policy);

    // 2. get_step_logs redacts secrets and applies tail_lines & max_tokens.
    let logs_resp: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "get_step_logs",
                "arguments": {
                    "run_id": async_run_id,
                    "step_id": "emit",
                    "tail_lines": 2,
                    "max_tokens": 20
                }
            }
        }))
        .send()
        .await
        .expect("get_step_logs")
        .json()
        .await
        .expect("json");
    let logs_sc = &logs_resp["result"]["structuredContent"];
    let text = logs_sc["logs"].as_str().expect("logs string");
    assert!(!text.contains(&secret_tok), "secret leaked: {text}");
    assert!(text.contains("[REDACTED_BY_SUMEX]"), "{text}");
    assert_eq!(logs_sc["total_lines"], 3);
    assert_eq!(logs_sc["returned_lines"], 2);
    assert_eq!(logs_sc["truncated"], true);

    // 3. Invalid wait_for_completion / blank run_id / missing step return proper errors.
    let bad_wait: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": { "repo_id": "mem", "wait_for_completion": "no" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_wait["error"]["code"], -32602);
    let blank_cancel: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": { "name": "cancel_run", "arguments": { "run_id": "   " } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blank_cancel["error"]["code"], -32602);
    let missing_cancel: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": { "name": "cancel_run", "arguments": { "run_id": "missing" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(missing_cancel["result"]["isError"], true);
    let finished_cancel: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": { "name": "cancel_run", "arguments": { "run_id": async_run_id } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        finished_cancel["result"]["structuredContent"]["cancelled"],
        false
    );

    // 4. Streaming POST /mcp with Accept: text/event-stream and _meta.progressToken emits
    // notifications/progress SSE events and a final JSON-RPC PASSED response.
    let ok_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mcp-301-sse",
  steps: [step("ok", { command: ["sh", "-c", "echo done"] })]
});"#;
    let sse_resp = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .header("accept", "text/event-stream")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "_meta": { "progressToken": "prog-20" },
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem",
                    "base_commit": "HEAD",
                    "unified_diff": "",
                    "extra_files": [
                        { "path": ".sumex/pipeline.ts", "op": "upsert", "content_utf8": ok_pipeline }
                    ]
                }
            }
        }))
        .send()
        .await
        .expect("streaming submit_patch");
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    let ctype = sse_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(ctype.contains("text/event-stream"), "{ctype}");
    let body = sse_resp.text().await.expect("sse body");
    let messages: Vec<Value> = body
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| serde_json::from_str::<Value>(s).ok())
        .collect();
    assert!(
        messages
            .iter()
            .any(|m| m["method"] == "notifications/progress"
                && m["params"]["progressToken"] == "prog-20"),
        "expected notifications/progress in SSE stream, got: {body}"
    );
    let final_msg = messages
        .iter()
        .find(|m| m.get("id") == Some(&json!(20)))
        .expect("final JSON-RPC response in SSE stream");
    assert_eq!(final_msg["result"]["structuredContent"]["state"], "PASSED");
    assert!(
        final_msg["result"]["structuredContent"]["virtual_tree_hash"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "expected persisted RunResult virtual_tree_hash from get_run, got {final_msg}"
    );

    // 5. Active async run cancelled via MCP cancel_run transitions to CANCELLED.
    let slow_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mcp-301-cancel",
  steps: [step("slow", { command: ["sleep", "5"] })]
});"#;
    let slow_resp: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem",
                    "base_commit": "HEAD",
                    "unified_diff": "",
                    "wait_for_completion": false,
                    "extra_files": [
                        { "path": ".sumex/pipeline.ts", "op": "upsert", "content_utf8": slow_pipeline }
                    ]
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let slow_run_id = slow_resp["result"]["structuredContent"]["run_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut step_started = false;
    if let Some((history, mut rx)) = engine.subscribe_async_run(&slow_run_id).await {
        if history.iter().any(|ev| {
            matches!(
                ev.payload,
                Some(sumex_server::engine::pb::run_event::Payload::StepStarted(_))
            )
        }) {
            step_started = true;
        } else {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while let Ok(ev) = rx.recv().await {
                    if matches!(
                        ev.payload,
                        Some(sumex_server::engine::pb::run_event::Payload::StepStarted(_))
                    ) {
                        step_started = true;
                        break;
                    }
                }
            })
            .await;
        }
    }
    assert!(step_started, "expected StepStarted before cancel_run");
    let cancel_resp: Value = client
        .post(&mcp_url)
        .bearer_auth(auth_tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": { "name": "cancel_run", "arguments": { "run_id": slow_run_id } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        cancel_resp["result"]["structuredContent"]["cancelled"],
        true
    );
    assert!(
        engine
            .drain_async_runs(std::time::Duration::from_secs(3))
            .await
    );
    let slow_done = engine.get_run(&slow_run_id).await.unwrap().unwrap();
    assert_eq!(slow_done.state, "CANCELLED");
}
