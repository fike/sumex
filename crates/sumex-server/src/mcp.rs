// SPDX-License-Identifier: Apache-2.0

mod compiler_cache;
mod jsonrpc;
mod sse;
mod tools;
mod ui;

use crate::engine::SumexEngine;
use crate::github::GitHubPoller;
use crate::scheduler::PipelineScheduler;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use jsonrpc::handle_mcp_post;
use serde::Deserialize;
use serde_json::{Value, json};
use sse::{handle_mcp_sse, stream_run_events_sse};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(super) struct TokenBucketState {
    pub(super) tokens: f64,
    pub(super) last_refill: Instant,
}

#[derive(Clone)]
pub struct HttpRateLimiter {
    pub(super) rate_per_sec: f64,
    pub(super) burst: f64,
    pub(super) state: Arc<Mutex<TokenBucketState>>,
}

impl HttpRateLimiter {
    pub(super) fn new(rate_per_sec: u32, burst: u32) -> Self {
        let cap = f64::from(burst.max(1));
        Self {
            rate_per_sec: f64::from(rate_per_sec.max(1)),
            burst: cap,
            state: Arc::new(Mutex::new(TokenBucketState {
                tokens: cap,
                last_refill: Instant::now(),
            })),
        }
    }

    pub(super) fn allow(&self) -> bool {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
        st.last_refill = now;
        st.tokens = (st.tokens + elapsed * self.rate_per_sec).min(self.burst);
        if st.tokens >= 1.0 {
            st.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
pub struct HttpState {
    pub engine: Arc<SumexEngine>,
    pub github_poller: Option<Arc<GitHubPoller>>,
    pub scheduler: Option<Arc<PipelineScheduler>>,
    pub(super) rate_limiter: HttpRateLimiter,
    pub(super) compiler_cache_rate_limiter: HttpRateLimiter,
    pub(super) ui_rate_limiter: HttpRateLimiter,
    pub(super) http_concurrency: Arc<tokio::sync::Semaphore>,
    pub(super) ui_concurrency: Arc<tokio::sync::Semaphore>,
    pub(super) compiler_cache_concurrency: Arc<tokio::sync::Semaphore>,
    pub(super) sse_semaphore: Arc<tokio::sync::Semaphore>,
    pub(super) sse_idle_timeout: Duration,
}

pub fn build_http_router(
    engine: Arc<SumexEngine>,
    github_poller: Option<Arc<GitHubPoller>>,
    scheduler: Option<Arc<PipelineScheduler>>,
) -> Router {
    let sec = engine.http_security().clone();
    let max_blob = engine.cas.max_blob_bytes();
    let state = HttpState {
        engine,
        github_poller,
        scheduler,
        rate_limiter: HttpRateLimiter::new(sec.rate_limit_per_sec, sec.rate_limit_burst),
        compiler_cache_rate_limiter: HttpRateLimiter::new(
            sec.compiler_cache_rate_limit_per_sec,
            sec.compiler_cache_rate_limit_burst,
        ),
        ui_rate_limiter: HttpRateLimiter::new(sec.ui_rate_limit_per_sec, sec.ui_rate_limit_burst),
        http_concurrency: Arc::new(tokio::sync::Semaphore::new(sec.max_http_concurrency.max(1))),
        ui_concurrency: Arc::new(tokio::sync::Semaphore::new(sec.max_ui_concurrency.max(1))),
        compiler_cache_concurrency: Arc::new(tokio::sync::Semaphore::new(
            sec.max_http_concurrency.max(64),
        )),
        sse_semaphore: Arc::new(tokio::sync::Semaphore::new(sec.max_sse_connections.max(1))),
        sse_idle_timeout: sec.sse_idle_timeout,
    };
    let compiler_cache = Router::new()
        .route(
            "/cache/sccache",
            any(compiler_cache::handle_compiler_cache_root),
        )
        .route(
            "/cache/sccache/",
            any(compiler_cache::handle_compiler_cache_root),
        )
        .route(
            "/cache/sccache/{*key}",
            any(compiler_cache::handle_compiler_cache_key),
        )
        .layer(axum::extract::DefaultBodyLimit::max(max_blob))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            compiler_cache::require_compiler_cache_auth_middleware,
        ));
    let public_ui = Router::new()
        .route("/runs/{run_id}", get(get_run_http))
        .route("/ui", get(ui::ui_index))
        .route("/ui/runs/{run_id}", get(ui::ui_index_run))
        .route("/ui/app.css", get(ui::ui_css))
        .route("/ui/app.js", get(ui::ui_js))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            ui_public_guard_middleware,
        ));
    let protected = Router::new()
        .route("/audit/verify", get(audit_verify))
        .route("/queue", get(queue_snapshot))
        .route("/github/status", get(github_status))
        .route("/scheduler/status", get(scheduler_status))
        .route("/cluster/status", get(cluster_status))
        .route("/metrics", get(get_metrics_prometheus))
        .route("/finops", get(get_finops_summary))
        .route("/runs", get(ui::list_runs_http))
        .route("/runs/{run_id}/logs", get(ui::get_run_logs_http))
        .route("/runs/{run_id}/events", get(stream_run_events_sse))
        .route("/admin/gc", post(run_gc))
        .route("/admin/github/rerun", post(admin_github_rerun))
        .route("/mcp", post(handle_mcp_post).get(handle_mcp_sse))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_bearer_middleware,
        ));
    Router::new()
        .route("/healthz", get(healthz))
        .merge(compiler_cache)
        .merge(public_ui)
        .merge(protected)
        .with_state(state)
}

pub(super) async fn require_bearer_middleware(
    State(state): State<HttpState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<Response, StatusCode> {
    let auth = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok());
    if !state.engine.verify_bearer(auth) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    validate_origin_and_host_for_request(
        request.headers(),
        state.engine.http_security(),
        state
            .engine
            .auth_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty()),
    )?;
    if !state.rate_limiter.allow() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let path = request.uri().path();
    let is_sse = path.ends_with("/events")
        || (path == "/mcp" && request.method() == axum::http::Method::GET);
    let _http_permit = if is_sse {
        None
    } else {
        Some(
            state
                .http_concurrency
                .clone()
                .try_acquire_owned()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        )
    };
    Ok(next.run(request).await)
}

pub(super) async fn ui_public_guard_middleware(
    State(state): State<HttpState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<Response, StatusCode> {
    let is_authenticated_api =
        request.uri().path().starts_with("/runs/") && !ui::prefers_html(request.headers());
    if is_authenticated_api {
        let auth = request
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        if !state.engine.verify_bearer(auth) {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }
    validate_origin_and_host_for_request(
        request.headers(),
        state.engine.http_security(),
        state
            .engine
            .auth_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty()),
    )?;
    let (limiter, concurrency) = if is_authenticated_api {
        (&state.rate_limiter, &state.http_concurrency)
    } else {
        (&state.ui_rate_limiter, &state.ui_concurrency)
    };
    if !limiter.allow() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let _http_permit = concurrency
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(next.run(request).await)
}

pub(super) fn is_loopback_name(host: &str) -> bool {
    let norm = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim())
        .to_ascii_lowercase();
    if norm == "localhost" {
        return true;
    }
    norm.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

pub(super) fn extract_host_and_port(raw_host: &str) -> Result<(String, Option<u16>), StatusCode> {
    let trimmed = raw_host.trim();
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '@' | '\\' | '?' | '#'))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let parsed =
        reqwest::Url::parse(&format!("http://{trimmed}")).map_err(|_| StatusCode::FORBIDDEN)?;
    let hostname = parsed
        .host_str()
        .map(|h| {
            h.strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(h)
                .to_ascii_lowercase()
        })
        .ok_or(StatusCode::FORBIDDEN)?;
    let port = if let Some(after_open) = trimmed.strip_prefix('[') {
        let (_, tail) = after_open.split_once(']').ok_or(StatusCode::FORBIDDEN)?;
        if tail.is_empty() {
            None
        } else if let Some(port_str) = tail.strip_prefix(':') {
            if port_str.is_empty() {
                None
            } else {
                Some(port_str.parse::<u16>().map_err(|_| StatusCode::FORBIDDEN)?)
            }
        } else {
            return Err(StatusCode::FORBIDDEN);
        }
    } else if let Some((_, port_str)) = trimmed.rsplit_once(':') {
        if port_str.is_empty() {
            None
        } else {
            Some(port_str.parse::<u16>().map_err(|_| StatusCode::FORBIDDEN)?)
        }
    } else {
        None
    };
    Ok((hostname, port))
}

fn parse_clean_origin(raw: &str) -> Option<(String, String, Option<u16>)> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed.host_str().map(|h| {
        h.strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(h)
            .to_ascii_lowercase()
    })?;
    Some((
        parsed.scheme().to_string(),
        host,
        parsed.port_or_known_default(),
    ))
}

#[cfg(test)]
pub(super) fn validate_origin_and_host(
    headers: &HeaderMap,
    cfg: &crate::engine::HttpSecurityConfig,
) -> Result<(), StatusCode> {
    validate_origin_and_host_for_request(headers, cfg, true)
}

pub(super) fn validate_origin_and_host_for_request(
    headers: &HeaderMap,
    cfg: &crate::engine::HttpSecurityConfig,
    has_auth_token: bool,
) -> Result<(), StatusCode> {
    let Some(hv) = headers.get("host") else {
        return Err(StatusCode::FORBIDDEN);
    };
    let raw = hv.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
    let (hostname, request_port) = extract_host_and_port(raw)?;
    let allowed_host = cfg.allowed_hosts.iter().any(|h| {
        h.trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(h.trim())
            .eq_ignore_ascii_case(&hostname)
    });
    let effective_strict =
        cfg.strict_loopback_host || (!has_auth_token && cfg.allowed_hosts.is_empty());
    if effective_strict && !is_loopback_name(&hostname) && !allowed_host {
        return Err(StatusCode::FORBIDDEN);
    }
    if !effective_strict && !cfg.allowed_hosts.is_empty() && !allowed_host {
        return Err(StatusCode::FORBIDDEN);
    }

    if let Some(ov) = headers.get("origin") {
        let raw_origin = ov.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
        let (origin_scheme, origin_host, origin_port) =
            parse_clean_origin(raw_origin).ok_or(StatusCode::FORBIDDEN)?;
        let explicitly_allowed = cfg.allowed_origins.iter().any(|a| {
            parse_clean_origin(a).is_some_and(|(s, h, p)| {
                s == origin_scheme && h.eq_ignore_ascii_case(&origin_host) && p == origin_port
            })
        });
        let expected_scheme = if cfg.expected_scheme.eq_ignore_ascii_case("https") {
            "https"
        } else {
            "http"
        };
        let req_effective_port =
            request_port.unwrap_or(if expected_scheme == "https" { 443 } else { 80 });
        let same_origin_or_loopback = origin_scheme == expected_scheme
            && origin_port == Some(req_effective_port)
            && (hostname.eq_ignore_ascii_case(&origin_host)
                || (is_loopback_name(&origin_host) && is_loopback_name(&hostname)));
        if !explicitly_allowed && !same_origin_or_loopback {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(())
}

pub(super) async fn healthz() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "sumex-server",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

pub(super) async fn audit_verify(
    State(state): State<HttpState>,
) -> Result<Json<Value>, StatusCode> {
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
        Err(e) => Ok(Json(json!({
            "valid": false,
            "error": state.engine.redact_str(&e.to_string())
        }))),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
struct QueuedPatchSummary {
    patch_id: String,
    repo_id: String,
    base_commit: String,
    touched_paths: Vec<String>,
    status: sumex_core::QueueItemStatus,
}

pub(super) async fn queue_snapshot(State(state): State<HttpState>) -> Json<Value> {
    let (active, merged, rejected) = {
        let mq = state
            .engine
            .merge_queue
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        mq.snapshot()
    };
    let active_summaries: Vec<QueuedPatchSummary> = active
        .into_iter()
        .map(|item| QueuedPatchSummary {
            patch_id: item.patch_id,
            repo_id: state.engine.redact_str(&item.repo_id),
            base_commit: item.base_commit,
            touched_paths: item
                .touched_paths
                .into_iter()
                .map(|p| state.engine.redact_str(&p))
                .collect(),
            status: item.status,
        })
        .collect();
    Json(json!({ "active": active_summaries, "merged": merged, "rejected": rejected }))
}

pub(super) async fn github_status(State(state): State<HttpState>) -> Json<Value> {
    match &state.github_poller {
        Some(p) => {
            let t = p.telemetry.read().await.clone();
            Json(json!({ "enabled": true, "telemetry": t }))
        }
        None => Json(json!({ "enabled": false })),
    }
}

pub(super) async fn scheduler_status(State(state): State<HttpState>) -> Json<Value> {
    match &state.scheduler {
        Some(s) => {
            let t = s.telemetry.read().await.clone();
            Json(json!({ "enabled": true, "telemetry": t }))
        }
        None => Json(json!({ "enabled": false })),
    }
}

pub(super) async fn cluster_status(State(state): State<HttpState>) -> Json<Value> {
    match &state.engine.worker_registry {
        Some(reg) => {
            let snap = reg.snapshot();
            Json(json!({ "enabled": true, "cluster": snap }))
        }
        None => Json(json!({ "enabled": false })),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct FinOpsQuery {
    pub(super) repo_id: Option<String>,
    pub(super) since_ms: Option<i64>,
}

pub(super) async fn get_metrics_prometheus(State(state): State<HttpState>) -> Response {
    match state.engine.render_prometheus_metrics().await {
        Ok(body) => (
            StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub(super) async fn get_finops_summary(
    State(state): State<HttpState>,
    query: Result<Query<FinOpsQuery>, QueryRejection>,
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
    if let Some(since) = q.since_ms
        && since < 0
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "since_ms must be a non-negative integer" })),
        )
            .into_response();
    }
    let repo_id = q
        .repo_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match state.engine.finops_summary(repo_id, q.since_ms).await {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub(super) async fn get_run_http(
    State(state): State<HttpState>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    let want_html = ui::prefers_html(&headers);
    if want_html && !state.engine.verify_bearer(auth) {
        return ui::ui_index_response(StatusCode::OK, true);
    }
    match state.engine.get_run(&run_id).await {
        Ok(Some(run)) => {
            if want_html {
                ui::ui_index_response(StatusCode::OK, true)
            } else {
                let mut payload = json!(run);
                if let Ok(Some(stored)) = state.engine.cas.get_run(&run_id).await
                    && let Some(obj) = payload.as_object_mut()
                {
                    obj.insert("actor_id".to_string(), json!(stored.actor_id));
                    obj.insert("actor_kind".to_string(), json!(stored.actor_kind));
                    obj.insert("model_name".to_string(), json!(stored.model_name));
                    obj.insert("session_id".to_string(), json!(stored.session_id));
                    obj.insert("attempt_number".to_string(), json!(stored.attempt_number));
                    obj.insert("tokens_saved".to_string(), json!(stored.tokens_saved));
                    obj.insert("compute_vcpu_ms".to_string(), json!(stored.compute_vcpu_ms));
                    obj.insert(
                        "cache_hits_exact".to_string(),
                        json!(stored.cache_hits_exact),
                    );
                    obj.insert("cache_hits_ast".to_string(), json!(stored.cache_hits_ast));
                    obj.insert("cache_misses".to_string(), json!(stored.cache_misses));
                }
                let mut resp = (StatusCode::OK, Json(payload)).into_response();
                resp.headers_mut().insert(
                    axum::http::header::VARY,
                    axum::http::HeaderValue::from_static("Accept"),
                );
                resp
            }
        }
        Ok(None) => {
            if want_html {
                ui::ui_index_response(StatusCode::NOT_FOUND, true)
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
#[derive(Debug, Deserialize)]
pub(super) struct AdminGitHubRerunRequest {
    pub(super) repo: String,
    #[serde(default)]
    pub(super) pr_number: Option<u64>,
    #[serde(default)]
    pub(super) branch: Option<String>,
    #[serde(default)]
    pub(super) tag: Option<String>,
    #[serde(default)]
    pub(super) head_sha: Option<String>,
}

pub(super) async fn admin_github_rerun(
    State(state): State<HttpState>,
    body: Result<Json<AdminGitHubRerunRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(j) => j,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "status": "error", "error": format!("invalid request JSON: {e}") })),
            )
                .into_response();
        }
    };
    let Some(poller) = state.github_poller.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "error", "error": "GitHub poller is not enabled" })),
        )
            .into_response();
    };
    let map_err = |err: crate::github::AdminRerunError| match err {
        crate::github::AdminRerunError::InvalidInput(msg) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "error": msg })),
        )
            .into_response(),
        crate::github::AdminRerunError::RepoNotMonitored(repo) => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "status": "error",
                "error": format!("repository '{repo}' is not monitored")
            })),
        )
            .into_response(),
    };
    let branch = req
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let tag = req.tag.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let target_count = usize::from(req.pr_number.is_some())
        + usize::from(branch.is_some())
        + usize::from(tag.is_some());
    if target_count != 1 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "status": "error",
                "error": "specify exactly one of pr_number, branch, or tag"
            })),
        )
            .into_response();
    }
    if let Some(pr_number) = req.pr_number {
        return match poller
            .request_pr_rerun(&req.repo, pr_number, req.head_sha.as_deref())
            .await
        {
            Ok(res) => (
                StatusCode::ACCEPTED,
                Json(json!({
                    "status": "accepted",
                    "repo": res.repo,
                    "pr_number": res.pr_number,
                    "head_sha": res.head_sha,
                    "cleared_failures": res.cleared_failures,
                    "cleared_seen_keys": res.cleared_seen_keys,
                })),
            )
                .into_response(),
            Err(err) => map_err(err),
        };
    }
    let ref_target = if let Some(b) = branch {
        crate::github::AdminRefTarget::Branch(b)
    } else {
        crate::github::AdminRefTarget::Tag(tag.unwrap_or_default())
    };
    match poller
        .request_ref_rerun(&req.repo, ref_target, req.head_sha.as_deref())
        .await
    {
        Ok(res) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "accepted",
                "repo": res.repo,
                "kind": res.kind,
                "reference": res.reference,
                "head_sha": res.head_sha,
                "cleared_failures": res.cleared_failures,
                "cleared_seen_keys": res.cleared_seen_keys,
            })),
        )
            .into_response(),
        Err(err) => map_err(err),
    }
}

pub(super) async fn run_gc(State(state): State<HttpState>) -> Response {
    match state
        .engine
        .run_gc_cycle(state.engine.gc_max_age_secs())
        .await
    {
        Ok(stats) => (StatusCode::OK, Json(json!({ "status": "ok", "gc": stats }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "status": "error",
                "error": state.engine.redact_str(&e.to_string())
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::sse::*;
    use super::*;
    use crate::engine::PatchSubmission;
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                        .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                        .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_sse.status(), StatusCode::OK);
        let b_sse = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            axum::body::to_bytes(r_sse.into_body(), usize::MAX),
        )
        .await
        .expect("SSE stream must close promptly")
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
                            .header("host", "127.0.0.1:8080")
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

        // Static data-free UI shell assets remain accessible without Bearer auth so browsers can
        // load the in-page token prompt, while enforcing Host/Origin checks and strict CSP headers.
        for path in ["/ui", "/ui/runs/run_missing", "/ui/app.css", "/ui/app.js"] {
            let ok_resp = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header("host", "127.0.0.1:8080")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(ok_resp.status(), StatusCode::OK, "expected 200 on {path}");
            assert!(ok_resp.headers().get("content-security-policy").is_some());
            assert_eq!(ok_resp.headers().get("cache-control").unwrap(), "no-store");
            let no_host = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                no_host.status(),
                StatusCode::FORBIDDEN,
                "expected 403 without Host on {path}"
            );
            let bad_origin = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header("host", "127.0.0.1:8080")
                        .header("origin", "https://evil.example")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                bad_origin.status(),
                StatusCode::FORBIDDEN,
                "expected 403 on cross-origin Origin for {path}"
            );
        }

        // Unauthenticated HTML navigation on /runs/{id} returns static shell with 200 + Vary: Accept.
        let html_unauth = app
            .clone()
            .oneshot(
                Request::get("/runs/run_missing")
                    .header("host", "127.0.0.1:8080")
                    .header("accept", "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_unauth.status(), StatusCode::OK);
        assert_eq!(html_unauth.headers().get("vary").unwrap(), "Accept");

        // Every non-health API/SSE/MCP route must deny missing, wrong, and malformed Authorization headers
        let protected: Vec<(&str, &str, Option<&str>)> = vec![
            ("GET", "/audit/verify", None),
            ("GET", "/queue", None),
            ("GET", "/github/status", None),
            ("GET", "/scheduler/status", None),
            ("GET", "/cluster/status", None),
            ("GET", "/metrics", None),
            ("GET", "/finops", None),
            ("GET", "/runs", None),
            ("GET", "/runs/run_missing", None),
            ("GET", "/runs/run_missing/logs", None),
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
                .header("authorization", "Bearer secret-tok")
                .header("host", "127.0.0.1:8080");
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            axum::body::to_bytes(resp.into_body(), 1024 * 1024),
        )
        .await
        .expect("SSE stream must close promptly")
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
                    .header("host", "127.0.0.1:8080")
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
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_found_resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn issue_119_red_mcp_protocol_2025_03_26_auth_op_mode_schema_and_sse() {
        use futures::StreamExt;

        let (app, _dir) = mk_test_router(Some("secret-tok")).await;

        // 1. Auth runs BEFORE JSON extraction/parsing (unauth + malformed JSON -> 401; auth + malformed -> 400 -32700)
        let unauth_malformed = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("content-type", "application/json")
                    .body(Body::from("{not-json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_malformed.status(), StatusCode::UNAUTHORIZED);

        let unauth_no_ct = app
            .clone()
            .oneshot(Request::post("/mcp").body(Body::from("{not-json")).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth_no_ct.status(), StatusCode::UNAUTHORIZED);

        let auth_malformed = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from("{not-json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_malformed.status(), StatusCode::BAD_REQUEST);
        let auth_malformed_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(auth_malformed.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(auth_malformed_json["error"]["code"], -32700);

        // 2. Notification omitting `id` returns HTTP 202 Accepted with empty body
        let notif_resp = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(notif_resp.status(), StatusCode::ACCEPTED);
        let notif_bytes = axum::body::to_bytes(notif_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(notif_bytes.is_empty(), "notification body must be empty");

        // 3. Mandatory `ping` method returns `{}`
        let ping_resp = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":77,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ping_resp.status(), StatusCode::OK);
        let ping_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(ping_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ping_json["id"], 77);
        assert_eq!(ping_json["result"], json!({}));

        // 4. Invalid `jsonrpc` version returns -32600 Invalid Request
        let bad_ver = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let bad_ver_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(bad_ver.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bad_ver_json["error"]["code"], -32600);

        // 5. Batch JSON-RPC request & all-notification batch
        let batch_notif = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"[{"jsonrpc":"2.0","method":"notifications/initialized"}]"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(batch_notif.status(), StatusCode::ACCEPTED);
        assert!(
            axum::body::to_bytes(batch_notif.into_body(), usize::MAX)
                .await
                .unwrap()
                .is_empty()
        );

        let batch_mixed = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":12,"method":"ping"}]"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(batch_mixed.status(), StatusCode::OK);
        let batch_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(batch_mixed.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let batch_arr = batch_json.as_array().unwrap();
        assert_eq!(batch_arr.len(), 1);
        assert_eq!(batch_arr[0]["id"], 12);

        // 6. Strict `extra_files[].op` validation: reject "DELETE" / "remove" / missing with -32602
        for bad_op in [json!("DELETE"), json!("remove"), Value::Null] {
            let bad_op_body = json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "submit_patch",
                    "arguments": {
                        "repo_id": "mem",
                        "base_commit": "HEAD",
                        "unified_diff": "",
                        "extra_files": [{ "path": "a.txt", "op": bad_op }]
                    }
                }
            })
            .to_string();
            let r = app
                .clone()
                .oneshot(
                    Request::post("/mcp")
                        .header("authorization", "Bearer secret-tok")
                        .header("host", "127.0.0.1:8080")
                        .header("content-type", "application/json")
                        .body(Body::from(bad_op_body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let v: Value = serde_json::from_slice(
                &axum::body::to_bytes(r.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                v["error"]["code"], -32602,
                "expected -32602 for bad op {bad_op:?}, got {v}"
            );
        }

        // Invalid `mode` returns -32602; valid executable `mode` (0o100755) executes `./bin/tool.sh`
        let bad_mode_body = json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem",
                    "base_commit": "HEAD",
                    "unified_diff": "",
                    "extra_files": [{ "path": "a.sh", "op": "upsert", "content_utf8": "hi", "mode": "755" }]
                }
            }
        })
        .to_string();
        let bad_mode_resp = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(bad_mode_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let bad_mode_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(bad_mode_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bad_mode_json["error"]["code"], -32602);

        let exec_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "mcp-mode",
  steps: [step("run", { command: ["./bin/tool.sh"] })]
});"#;
        let exec_body = json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": {
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "mem",
                    "base_commit": "HEAD",
                    "unified_diff": "",
                    "extra_files": [
                        { "path": ".sumex/pipeline.ts", "op": "upsert", "content_utf8": exec_pipeline },
                        { "path": "bin/tool.sh", "op": "upsert", "content_utf8": "#!/bin/sh\necho mcp-exec-ok\n", "mode": 0o100755 }
                    ]
                }
            }
        })
        .to_string();
        let exec_resp = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(exec_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let exec_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(exec_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            exec_json["result"]["structuredContent"]["state"], "PASSED",
            "MCP extra_files[].mode=0o100755 must allow ./bin/tool.sh execution: {exec_json}"
        );

        // 7. tools/list schema declares `actor`, `speculative_queue`, and `extra_files[].mode`
        let tools_resp = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":24,"method":"tools/list"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tools_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(tools_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let submit_schema = &tools_json["result"]["tools"][0]["inputSchema"];
        assert!(submit_schema["properties"]["actor"].is_object());
        assert!(submit_schema["properties"]["speculative_queue"].is_object());
        assert!(
            submit_schema["properties"]["extra_files"]["items"]["properties"]["mode"].is_object()
        );

        // 8. `GET /mcp` emits initial `endpoint` event and stays open (does not immediately return EOF)
        let sse_mcp = app
            .clone()
            .oneshot(
                Request::get("/mcp")
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_mcp.status(), StatusCode::OK);
        let mut body_stream = sse_mcp.into_body().into_data_stream();
        let first_frame =
            tokio::time::timeout(std::time::Duration::from_secs(1), body_stream.next())
                .await
                .unwrap()
                .expect("initial endpoint event")
                .unwrap();
        assert!(String::from_utf8_lossy(&first_frame).contains("event: endpoint"));
        let next_frame =
            tokio::time::timeout(std::time::Duration::from_millis(80), body_stream.next()).await;
        assert!(
            next_frame.is_err(),
            "GET /mcp SSE stream must remain open instead of closing immediately: {next_frame:?}"
        );

        // 9. Live vs replay `run_completed` SSE events emit aligned JSON shapes
        let run_id = exec_json["result"]["structuredContent"]["run_id"]
            .as_str()
            .unwrap()
            .to_string();
        let replay_resp = app
            .oneshot(
                Request::get(format!("/runs/{run_id}/events"))
                    .header("authorization", "Bearer secret-tok")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let replay_text = String::from_utf8(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                axum::body::to_bytes(replay_resp.into_body(), usize::MAX),
            )
            .await
            .expect("SSE stream must close promptly")
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        let replay_data_line = replay_text
            .lines()
            .find_map(|l| l.strip_prefix("data:"))
            .unwrap()
            .trim();
        let replay_json: Value = serde_json::from_str(replay_data_line).unwrap();

        // Re-construct live RunCompleted event from `run_result_to_completed_event` for direct shape comparison
        let live_ev = crate::engine::pb::RunEvent {
            run_id: run_id.clone(),
            timestamp_unix_ms: 1,
            payload: Some(crate::engine::pb::run_event::Payload::RunCompleted(
                crate::engine::pb::RunCompletedEvent {
                    final_state: crate::engine::pb::RunState::Passed as i32,
                    patch_to_feedback_ms: replay_json["patch_to_feedback_ms"].as_u64().unwrap(),
                    steps: vec![],
                    policy: Some(crate::engine::pb::PolicySummary {
                        risk_level: "HIGH".into(),
                        decision: "HUMAN_REVIEW_REQUIRED".into(),
                        violations: vec!["PIPELINE_MODIFIED_BY_AGENT".into()],
                        blast_radius_score: 0.5,
                        blast_radius_contributors: vec![],
                    }),
                    provenance_cas_hash: replay_json["provenance_cas_hash"]
                        .as_str()
                        .unwrap_or("")
                        .to_string(),
                    provenance_bundle_cas_hash: String::new(),
                    eval_verdicts: vec![],
                },
            )),
        };
        let (ev_name, live_data_str) = run_event_to_sse(&live_ev).unwrap();
        assert_eq!(ev_name, "run_completed");
        let live_json: Value = serde_json::from_str(&live_data_str).unwrap();
        for key in [
            "run_id",
            "state",
            "patch_to_feedback_ms",
            "provenance_cas_hash",
            "policy",
            "steps",
        ] {
            assert!(
                live_json.get(key).is_some(),
                "live run_completed missing {key}: {live_json}"
            );
            assert!(
                replay_json.get(key).is_some(),
                "replay run_completed missing {key}: {replay_json}"
            );
        }
        assert_eq!(live_json["state"], "PASSED");
        assert_eq!(replay_json["state"], "PASSED");
    }

    #[tokio::test]
    async fn issue_65_metrics_and_finops_endpoints_and_mcp_tool_persist_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let cas = CasStore::open(&data_dir).await.unwrap();
        let audit = AuditLog::open(data_dir.join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("finops-tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let app = build_http_router(engine, None, None);

        // Unauthorized /metrics and /finops return 401
        for path in ["/metrics", "/finops"] {
            let unauth = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        }

        // Invalid /finops query parameters return 400
        for bad_q in ["/finops?since_ms=abc", "/finops?since_ms=-5"] {
            let bad = app
                .clone()
                .oneshot(
                    Request::get(bad_q)
                        .header("authorization", "Bearer finops-tok")
                        .header("host", "127.0.0.1:8080")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                bad.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 for {bad_q}"
            );
        }

        let fail_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "http-finops",
  steps: [step("check", { command: ["sh", "-c", "echo 'error[E0308]: fail' >&2; exit 1"], resources: { vcpus: 2 } })]
});"#;
        let pass_pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "http-finops",
  steps: [step("check", { command: ["sh", "-c", "echo ok"], resources: { vcpus: 2 } })]
});"#;

        // 1. Submit failing patch on repo-one (session s-http) + passing patch on repo-one + blocked on repo-two
        for (id, repo, pipe, model, sid) in [
            (1, "org/repo-one", fail_pipeline, "claude-sonnet", "s-http"),
            (2, "org/repo-one", pass_pipeline, "claude-sonnet", "s-http"),
            (3, "org/repo-two", pass_pipeline, "gpt-5", "s-other"),
        ] {
            let body = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "submit_patch",
                    "arguments": {
                        "repo_id": repo,
                        "base_commit": "HEAD",
                        "unified_diff": if id == 3 {
                            format!("diff --git a/a.txt b/a.txt\nnew file mode 100644\n--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1 @@\n+{}{}\n", "ghp_", "x".repeat(36))
                        } else {
                            String::new()
                        },
                        "extra_files": [{ "path": ".sumex/pipeline.ts", "op": "upsert", "content_utf8": pipe }],
                        "actor": { "agent_id": "mcp-bot", "model": model, "session_id": sid }
                    }
                }
            })
            .to_string();
            let resp = app
                .clone()
                .oneshot(
                    Request::post("/mcp")
                        .header("authorization", "Bearer finops-tok")
                        .header("host", "127.0.0.1:8080")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // Verify GET /metrics content-type and Prometheus metrics
        let m_resp = app
            .clone()
            .oneshot(
                Request::get("/metrics")
                    .header("authorization", "Bearer finops-tok")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(m_resp.status(), StatusCode::OK);
        assert_eq!(
            m_resp
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/plain; version=0.0.4; charset=utf-8")
        );
        let m_text = String::from_utf8(
            axum::body::to_bytes(m_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        for expected in [
            "sumex_runs_total{state=\"PASSED\"} 1",
            "sumex_runs_total{state=\"FAILED\"} 1",
            "sumex_runs_total{state=\"BLOCKED_BY_POLICY\"} 1",
            "sumex_step_cache_total{hit_kind=\"NONE\"} 2",
            "sumex_patch_to_feedback_ms_bucket{le=\"+Inf\"} 3",
            "sumex_distillation_compression_ratio_bucket{le=\"+Inf\"}",
            "sumex_agent_convergence_loops_bucket{le=\"+Inf\"} 1",
            "sumex_tokens_saved_total",
            "sumex_compute_vcpu_ms_total",
            "sumex_finops_abandonment_rate 0.5",
            "sumex_cluster_workers_total 0",
            "sumex_cluster_slots_total 0",
            "sumex_cluster_in_flight_slots 0",
            "sumex_cluster_queued_steps 0",
            "sumex_queue_wait_ms_bucket{le=\"+Inf\"}",
            "sumex_pool_b_claims_in_flight 0",
            "sumex_pool_b_claim_ready_ms_bucket{le=\"+Inf\"}",
            "sumex_pool_b_circuit_breaker_open 0",
        ] {
            assert!(
                m_text.contains(expected),
                "missing '{expected}' in /metrics output:\n{m_text}"
            );
        }

        // Verify GET /finops unfiltered and filtered by ?repo_id=
        let f_all = app
            .clone()
            .oneshot(
                Request::get("/finops")
                    .header("authorization", "Bearer finops-tok")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(f_all.status(), StatusCode::OK);
        let f_all_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(f_all.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(f_all_json["total_runs"], 3);
        assert_eq!(f_all_json["converged_sessions"], 1);
        assert_eq!(f_all_json["abandoned_sessions"], 1);
        assert_eq!(f_all_json["by_repo"].as_array().unwrap().len(), 2);
        assert_eq!(f_all_json["by_agent"].as_array().unwrap().len(), 2);

        let f_repo = app
            .clone()
            .oneshot(
                Request::get("/finops?repo_id=org/repo-one")
                    .header("authorization", "Bearer finops-tok")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(f_repo.status(), StatusCode::OK);
        let f_repo_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(f_repo.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(f_repo_json["total_runs"], 2);
        assert_eq!(f_repo_json["abandonment_rate"], 0.0);

        // Verify MCP `get_finops` tool + invalid since_ms validation
        let mcp_finops_body = json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": { "name": "get_finops", "arguments": { "repo_id": "org/repo-one" } }
        })
        .to_string();
        let mcp_finops = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer finops-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(mcp_finops_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mcp_finops.status(), StatusCode::OK);
        let mcp_finops_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(mcp_finops.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            mcp_finops_json["result"]["structuredContent"]["total_runs"],
            2
        );

        let mcp_bad_since = app
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer finops-tok")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 100,
                            "method": "tools/call",
                            "params": { "name": "get_finops", "arguments": { "since_ms": -1 } }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let mcp_bad_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(mcp_bad_since.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(mcp_bad_json["error"]["code"], -32602);

        // Simulate server restart: fresh SumexEngine & Router on the same SQLite DB retains /finops and /metrics totals!
        let cas_reopened = CasStore::open(&data_dir).await.unwrap();
        let audit_reopened = AuditLog::open(data_dir.join("audit.jsonl")).unwrap();
        let engine_reopened = Arc::new(SumexEngine::new(
            cas_reopened,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("finops-tok".into()),
            audit_reopened,
            None,
            SecretVault::new(),
        ));
        let app_reopened = build_http_router(engine_reopened, None, None);

        let f_reopened = app_reopened
            .clone()
            .oneshot(
                Request::get("/finops")
                    .header("authorization", "Bearer finops-tok")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(f_reopened.status(), StatusCode::OK);
        let f_reopened_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(f_reopened.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(f_reopened_json["total_runs"], 3);
        assert_eq!(f_reopened_json["converged_sessions"], 1);
        assert_eq!(f_reopened_json["abandoned_sessions"], 1);

        let m_reopened = app_reopened
            .oneshot(
                Request::get("/metrics")
                    .header("authorization", "Bearer finops-tok")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(m_reopened.status(), StatusCode::OK);
        let m_reopened_text = String::from_utf8(
            axum::body::to_bytes(m_reopened.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(m_reopened_text.contains("sumex_runs_total{state=\"PASSED\"} 1"));
        assert!(m_reopened_text.contains("sumex_runs_total{state=\"FAILED\"} 1"));
        assert!(m_reopened_text.contains("sumex_runs_total{state=\"BLOCKED_BY_POLICY\"} 1"));
        assert!(m_reopened_text.contains("sumex_finops_abandonment_rate 0.5"));
    }

    #[tokio::test]
    async fn issue_200_http_origin_host_batch_rate_sse_and_overload_limits() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let sec = crate::engine::HttpSecurityConfig {
            strict_loopback_host: true,
            allowed_hosts: vec!["ci.internal".into()],
            allowed_origins: vec!["https://ui.internal".into()],
            expected_scheme: "http".into(),
            rate_limit_per_sec: 1,
            rate_limit_burst: 20,
            compiler_cache_rate_limit_per_sec: 600,
            compiler_cache_rate_limit_burst: 1200,
            ui_rate_limit_per_sec: 30,
            ui_rate_limit_burst: 60,
            max_http_concurrency: 16,
            max_ui_concurrency: 32,
            max_sse_connections: 1,
            sse_idle_timeout: Duration::from_millis(80),
        };
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                Some("tok-lim".into()),
                audit,
                None,
                SecretVault::new(),
            )
            .with_http_security(sec)
            .with_max_concurrent_runs(1),
        );
        let app = build_http_router(engine.clone(), None, None);

        // 1. Reject DNS-rebinding Host and cross-origin Origin on /mcp and /admin/gc.
        let bad_host = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer tok-lim")
                    .header("host", "evil.example:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

        let bad_origin = app
            .clone()
            .oneshot(
                Request::post("/admin/gc")
                    .header("authorization", "Bearer tok-lim")
                    .header("host", "127.0.0.1:8080")
                    .header("origin", "https://evil.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

        let ok_origin = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer tok-lim")
                    .header("host", "ci.internal:8080")
                    .header("origin", "https://ui.internal")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_origin.status(), StatusCode::OK);

        // 2. Reject JSON-RPC batch > 32, allow batch of 2.
        let too_many: Vec<Value> = (0..33)
            .map(|i| json!({"jsonrpc":"2.0","id":i,"method":"ping"}))
            .collect();
        let batch_err = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer tok-lim")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&too_many).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(batch_err.status(), StatusCode::BAD_REQUEST);
        let batch_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(batch_err.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(batch_json["error"]["code"], -32600);

        let ok_batch = json!([
            {"jsonrpc":"2.0","id":1,"method":"ping"},
            {"jsonrpc":"2.0","id":2,"method":"ping"}
        ]);
        let batch_ok = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer tok-lim")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&ok_batch).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(batch_ok.status(), StatusCode::OK);

        // 3. SSE cap returns 429 when saturated and releases slot once stream finishes.
        let sse1 = app
            .clone()
            .oneshot(
                Request::get("/mcp")
                    .header("authorization", "Bearer tok-lim")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse1.status(), StatusCode::OK);
        let sse2 = app
            .clone()
            .oneshot(
                Request::get("/mcp")
                    .header("authorization", "Bearer tok-lim")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse2.status(), StatusCode::TOO_MANY_REQUESTS);
        // Draining sse1 terminates cleanly after idle timeout (80ms) and frees the slot.
        let _ = axum::body::to_bytes(sse1.into_body(), usize::MAX)
            .await
            .unwrap();
        let sse3 = app
            .clone()
            .oneshot(
                Request::get("/mcp")
                    .header("authorization", "Bearer tok-lim")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse3.status(), StatusCode::OK);
        drop(sse3);

        // 4. Active-run semaphore rejects concurrent run beyond max_concurrent_runs with -32029.
        let held_permit = engine.try_acquire_run_permit_for_test().unwrap();
        let overloaded = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header("authorization", "Bearer tok-lim")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 99,
                            "method": "tools/call",
                            "params": {
                                "name": "submit_patch",
                                "arguments": {
                                    "repo_id": "org/none",
                                    "unified_diff": ""
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(overloaded.status(), StatusCode::OK);
        let ov_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(overloaded.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ov_json["error"]["code"], -32029);
        drop(held_permit);

        // 5. Rate limiter returns 429 once burst is exhausted.
        let mut saw_429 = false;
        for _ in 0..25 {
            let r = app
                .clone()
                .oneshot(
                    Request::get("/cluster/status")
                        .header("authorization", "Bearer tok-lim")
                        .header("host", "127.0.0.1:8080")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                saw_429 = true;
                break;
            }
        }
        assert!(saw_429, "expected rate limiter to return 429 after burst");
    }

    #[tokio::test]
    async fn issue_200_run_gc_and_audit_verify_redact_vault_secrets_from_errors() {
        let dir = tempfile::tempdir().unwrap();
        let leaked_val = format!("vault_err_{}", "m".repeat(24));
        let cas_dir = dir.path().join(format!("cas_{leaked_val}"));
        let cas = CasStore::open(&cas_dir).await.unwrap();
        let audit_path = dir.path().join("audit.jsonl");
        let audit = AuditLog::open(&audit_path).unwrap();

        let mut vault = SecretVault::new();
        vault.insert("ERR_SECRET", &leaked_val);
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            vault,
        ));

        // Corrupt CAS path (echoes path containing `leaked_val`) and audit log line.
        std::fs::remove_dir_all(&cas_dir).unwrap();
        std::fs::write(&cas_dir, b"not a directory").unwrap();
        std::fs::write(&audit_path, format!("invalid_json_{leaked_val}\n")).unwrap();

        let app = build_http_router(engine, None, None);
        let gc_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/gc")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gc_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let gc_body = String::from_utf8(
            axum::body::to_bytes(gc_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!gc_body.contains(&leaked_val));

        let audit_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/audit/verify")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(audit_resp.status(), StatusCode::OK);
        let audit_body = String::from_utf8(
            axum::body::to_bytes(audit_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!audit_body.contains(&leaked_val));
        assert!(audit_body.contains("\"valid\":false"));
    }

    #[tokio::test]
    async fn issue_204_sse_streams_close_promptly_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                Some("tok-shut".into()),
                audit,
                None,
                SecretVault::new(),
            )
            .with_shutdown(rx),
        );
        let _keep_tx = engine.register_events("run-live");
        let app = build_http_router(engine, None, None);

        let mcp_resp = app
            .clone()
            .oneshot(
                Request::get("/mcp")
                    .header("authorization", "Bearer tok-shut")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mcp_resp.status(), StatusCode::OK);
        let mcp_body = mcp_resp.into_body();

        let run_resp = app
            .oneshot(
                Request::get("/runs/run-live/events")
                    .header("authorization", "Bearer tok-shut")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        let run_body = run_resp.into_body();

        let mcp_task =
            tokio::spawn(async move { axum::body::to_bytes(mcp_body, 64 * 1024).await.unwrap() });
        let run_task =
            tokio::spawn(async move { axum::body::to_bytes(run_body, 64 * 1024).await.unwrap() });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        tx.send(true).unwrap();

        let mcp_bytes = tokio::time::timeout(std::time::Duration::from_secs(1), mcp_task)
            .await
            .expect("GET /mcp SSE must close promptly on shutdown")
            .unwrap();
        assert!(String::from_utf8_lossy(&mcp_bytes).contains("/mcp"));

        let _run_bytes = tokio::time::timeout(std::time::Duration::from_secs(1), run_task)
            .await
            .expect("run events SSE must close promptly on shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn wave_a2_global_host_origin_cross_port_and_finops_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let dyn_secret = format!("ghp_{}", "f".repeat(36));
        let cas_dir = dir.path().join(format!("cas_{dyn_secret}"));
        let cas = CasStore::open(&cas_dir).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let mut vault = SecretVault::new();
        vault.insert("FINOPS_ERR_SEC", &dyn_secret);
        let sec = crate::engine::HttpSecurityConfig {
            strict_loopback_host: true,
            allowed_hosts: vec!["ci.internal".into(), "[::1]".into()],
            allowed_origins: vec!["https://ui.internal".into()],
            ..crate::engine::HttpSecurityConfig::default()
        };
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                Some("tok-sec".into()),
                audit,
                None,
                vault,
            )
            .with_http_security(sec),
        );
        let app = build_http_router(engine.clone(), None, None);

        // 1. Missing Host header fails closed (403) across protected routes, while /healthz stays open.
        assert_eq!(
            app.clone()
                .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        for (method, path) in [("GET", "/metrics"), ("GET", "/finops"), ("POST", "/mcp")] {
            let mut b = Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", "Bearer tok-sec");
            let body = if method == "POST" {
                b = b.header("content-type", "application/json");
                Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
            } else {
                Body::empty()
            };
            assert_eq!(
                app.clone()
                    .oneshot(b.body(body).unwrap())
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN,
                "expected 403 without Host for {method} {path}"
            );
        }

        // 2. Host parsing edge cases (IPv6, invalid port, userinfo, path, trailing colon, bad chars).
        assert_eq!(
            extract_host_and_port("[::1]:8080"),
            Ok(("::1".into(), Some(8080)))
        );
        assert_eq!(extract_host_and_port("[::1]"), Ok(("::1".into(), None)));
        assert_eq!(
            extract_host_and_port("ci.internal:443"),
            Ok(("ci.internal".into(), Some(443)))
        );
        assert_eq!(
            extract_host_and_port("ci.internal:"),
            Ok(("ci.internal".into(), None))
        );
        assert_eq!(extract_host_and_port("[::1]:"), Ok(("::1".into(), None)));
        for bad_host in [
            "",
            "evil.example/path",
            "user@127.0.0.1:8080",
            "127.0.0.1:notaport",
            "[::1]:notaport",
            "[::1]extra",
            "127.0.0.1?q=1",
            "127.0.0.1#frag",
            "127.0.0.1\\x",
            "127.0.0.1 8080",
            "127.0.0.1\t:8080",
            "127.0.0.1\x07",
            "   ",
        ] {
            assert_eq!(
                extract_host_and_port(bad_host),
                Err(StatusCode::FORBIDDEN),
                "expected FORBIDDEN for bad host '{bad_host}'"
            );
        }

        // 3. Cross-port loopback Origin rejected; same-port loopback accepted.
        let mut h_cross_port = HeaderMap::new();
        h_cross_port.insert("host", "127.0.0.1:8080".parse().unwrap());
        h_cross_port.insert("origin", "http://127.0.0.1:3000".parse().unwrap());
        assert_eq!(
            validate_origin_and_host(&h_cross_port, engine.http_security()),
            Err(StatusCode::FORBIDDEN)
        );
        h_cross_port.insert("origin", "http://localhost".parse().unwrap());
        assert_eq!(
            validate_origin_and_host(&h_cross_port, engine.http_security()),
            Err(StatusCode::FORBIDDEN)
        );
        h_cross_port.insert("origin", "http://localhost:8080".parse().unwrap());
        assert_eq!(
            validate_origin_and_host(&h_cross_port, engine.http_security()),
            Ok(())
        );
        h_cross_port.insert("origin", "http://127.0.0.1:8080".parse().unwrap());
        assert_eq!(
            validate_origin_and_host(&h_cross_port, engine.http_security()),
            Ok(())
        );
        h_cross_port.insert("origin", "http://ci.internal:8080".parse().unwrap());
        assert_eq!(
            validate_origin_and_host(&h_cross_port, engine.http_security()),
            Err(StatusCode::FORBIDDEN)
        );

        // 4. Explicit allowed_origins checks scheme, host, and effective port strictly.
        let mut h_allow = HeaderMap::new();
        h_allow.insert("host", "ci.internal:8080".parse().unwrap());
        for (origin, expected) in [
            ("https://ui.internal", Ok(())),
            ("https://ui.internal:443", Ok(())),
            ("https://ui.internal/", Ok(())),
            ("http://ui.internal", Err(StatusCode::FORBIDDEN)),
            ("http://ui.internal:443", Err(StatusCode::FORBIDDEN)),
            ("https://ui.internal:8443", Err(StatusCode::FORBIDDEN)),
            ("https://ui.internal/sub", Err(StatusCode::FORBIDDEN)),
            ("https://ui.internal?q=1", Err(StatusCode::FORBIDDEN)),
            ("https://ui.internal#frag", Err(StatusCode::FORBIDDEN)),
            ("https://user@ui.internal", Err(StatusCode::FORBIDDEN)),
            ("https://:pass@ui.internal", Err(StatusCode::FORBIDDEN)),
            ("ftp://ui.internal", Err(StatusCode::FORBIDDEN)),
            ("http://127.0.0.1:8080", Err(StatusCode::FORBIDDEN)),
        ] {
            h_allow.insert("origin", origin.parse().unwrap());
            assert_eq!(
                validate_origin_and_host(&h_allow, engine.http_security()),
                expected,
                "origin '{origin}'"
            );
        }

        // 5. Default-port HTTPS reverse proxy case (Host without explicit port) and exact scheme check.
        let https_cfg = crate::engine::HttpSecurityConfig {
            strict_loopback_host: false,
            allowed_hosts: vec!["ci.internal".into()],
            ..crate::engine::HttpSecurityConfig::default().with_expected_scheme("https")
        };
        let mut h_tls = HeaderMap::new();
        h_tls.insert("host", "ci.internal".parse().unwrap());
        h_tls.insert("origin", "https://ci.internal".parse().unwrap());
        assert_eq!(
            validate_origin_and_host(&h_tls, engine.http_security()),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(validate_origin_and_host(&h_tls, &https_cfg), Ok(()));
        h_tls.insert("origin", "http://ci.internal".parse().unwrap());
        assert_eq!(
            validate_origin_and_host(&h_tls, &https_cfg),
            Err(StatusCode::FORBIDDEN)
        );
        h_tls.insert("origin", "https://ci.internal:8443".parse().unwrap());
        assert_eq!(
            validate_origin_and_host(&h_tls, &https_cfg),
            Err(StatusCode::FORBIDDEN)
        );
        let mut h_scheme_mismatch = HeaderMap::new();
        h_scheme_mismatch.insert("host", "127.0.0.1:8080".parse().unwrap());
        h_scheme_mismatch.insert("origin", "https://127.0.0.1:8080".parse().unwrap());
        assert_eq!(
            validate_origin_and_host(&h_scheme_mismatch, engine.http_security()),
            Err(StatusCode::FORBIDDEN)
        );

        // 6. Strict non-loopback mode rejects hosts outside non-empty allowed_hosts.
        let non_loopback_cfg = crate::engine::HttpSecurityConfig {
            strict_loopback_host: false,
            allowed_hosts: vec!["ci.internal".into()],
            ..crate::engine::HttpSecurityConfig::default()
        };
        let mut h_nl = HeaderMap::new();
        h_nl.insert("host", "127.0.0.1:8080".parse().unwrap());
        assert_eq!(
            validate_origin_and_host(&h_nl, &non_loopback_cfg),
            Err(StatusCode::FORBIDDEN)
        );
        h_nl.insert("host", "ci.internal".parse().unwrap());
        assert_eq!(validate_origin_and_host(&h_nl, &non_loopback_cfg), Ok(()));

        // 7. get_finops MCP tool redacts engine errors.
        std::fs::remove_dir_all(&cas_dir).unwrap();
        std::fs::write(&cas_dir, b"not a directory").unwrap();
        let err = tools::dispatch_tool(&engine, "get_finops", json!({})).await;
        match err {
            Err(tools::ToolDispatchError::Execution(msg)) => {
                assert!(!msg.contains(&dyn_secret), "{msg}");
            }
            _ => panic!("expected redacted ToolDispatchError::Execution from get_finops"),
        }
    }

    #[tokio::test]
    async fn issue_261_admin_github_rerun_endpoint_auth_validation_and_trigger() {
        use axum::http::HeaderMap;
        use axum::response::IntoResponse;
        use axum::routing::get;
        use std::process::Command;

        let post_rerun =
            |app: Router, tok: Option<&str>, host: &str, origin: Option<&str>, body: &str| {
                let mut builder = Request::post("/admin/github/rerun")
                    .header("host", host)
                    .header("content-type", "application/json");
                if let Some(t) = tok {
                    builder = builder.header("authorization", format!("Bearer {t}"));
                }
                if let Some(o) = origin {
                    builder = builder.header("origin", o);
                }
                let req = builder.body(Body::from(body.to_string())).unwrap();
                async move { app.oneshot(req).await.unwrap() }
            };

        // 1. Poller disabled -> 401/403/503/400 checks
        let (no_poller_app, _tmp1) = mk_test_router(Some("adm-tok")).await;
        assert_eq!(
            post_rerun(
                no_poller_app.clone(),
                None,
                "127.0.0.1:8080",
                None,
                r#"{"repo":"acme/demo","pr_number":1}"#
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            post_rerun(
                no_poller_app.clone(),
                Some("adm-tok"),
                "evil.example",
                None,
                r#"{"repo":"acme/demo","pr_number":1}"#
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post_rerun(
                no_poller_app.clone(),
                Some("adm-tok"),
                "127.0.0.1:8080",
                Some("http://evil.example"),
                r#"{"repo":"acme/demo","pr_number":1}"#
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post_rerun(
                no_poller_app.clone(),
                Some("adm-tok"),
                "127.0.0.1:8080",
                None,
                "{bad json"
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            post_rerun(
                no_poller_app,
                Some("adm-tok"),
                "127.0.0.1:8080",
                None,
                r#"{"repo":"acme/demo","pr_number":1}"#
            )
            .await
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // 2. Live mock GitHub poller
        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/adm");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "adm-rerun",
  steps: [step("ok", { command: ["echo", "adm-ok"], cache_policy: "disabled" })]
});"#,
        )
        .unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "ci@sumex.dev"],
            vec!["config", "user.name", "Sumex"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "init"],
        ] {
            assert!(
                Command::new("git")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let sha1 = String::from_utf8_lossy(
            &Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        let gh_sha = sha1.clone();
        let gh_app = Router::new()
            .route(
                "/repos/acme/adm/pulls",
                get(move |headers: HeaderMap| {
                    let s = gh_sha.clone();
                    async move {
                        if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                            == Some("\"adm-e1\"")
                        {
                            return StatusCode::NOT_MODIFIED.into_response();
                        }
                        let mut resp = Json(json!([{
                            "number": 42,
                            "title": "Admin rerun PR",
                            "head": { "sha": s, "ref": "feat/adm", "repo": { "full_name": "acme/adm" } },
                            "base": { "sha": s, "ref": "main", "repo": { "full_name": "acme/adm" } },
                            "user": { "login": "fike" },
                            "author_association": "OWNER"
                        }]))
                        .into_response();
                        resp.headers_mut()
                            .insert("etag", "\"adm-e1\"".parse().unwrap());
                        resp
                    }
                }),
            )
            .route(
                "/repos/acme/adm/issues/{pr}/comments",
                get(|| async { Json(json!([])) }).post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(json!({ "id": 1, "html_url": "https://github.com/acme/adm/pull/42#issuecomment-1" })),
                    )
                }),
            )
            .route(
                "/repos/acme/adm/check-runs",
                post(|| async { (StatusCode::CREATED, Json(json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/adm/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(json!({ "id": 1 }))) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, gh_app).await;
        });

        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("adm-tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = Arc::new(
            GitHubPoller::new(
                crate::github::GitHubConfig {
                    repos: vec!["acme/adm".into()],
                    token: Some("pat_adm".into()),
                    app_auth: None,
                    poll_interval_secs: 60,
                    api_base_url: format!("http://{addr}"),
                    git_clone_base_url: repos_root.to_string_lossy().to_string(),
                    mirrors_dir: dir.path().join("mirrors"),
                    state_path: Some(dir.path().join("state.json")),
                    seed_initial_refs: false,
                    dry_run_status: false,
                },
                engine.clone(),
            )
            .with_recheck_comments(false),
        );
        assert_eq!(poller.monitored_repos(), &["acme/adm".to_string()]);
        let app = build_http_router(engine, Some(poller.clone()), None);

        // Input validation & unmonitored repo
        for (body, expected) in [
            (
                r#"{"repo":"../bad","pr_number":1}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"repo":"acme/adm","pr_number":0}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"repo":"acme/adm","pr_number":1,"head_sha":"--exec=bad"}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"repo":"acme/other","pr_number":1}"#,
                StatusCode::NOT_FOUND,
            ),
        ] {
            assert_eq!(
                post_rerun(app.clone(), Some("adm-tok"), "127.0.0.1:8080", None, body)
                    .await
                    .status(),
                expected,
                "body={body}"
            );
        }

        // Initial poll evaluates PR #42 once
        poller.poll_repo("acme/adm").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);

        // Stale head_sha request is accepted, does not re-run PR #42 (different SHA)
        let stale_resp = post_rerun(
            app.clone(),
            Some("adm-tok"),
            "127.0.0.1:8080",
            None,
            r#"{"repo":"ACME/ADM","pr_number":42,"head_sha":"0000000000000000000000000000000000000000"}"#,
        )
        .await;
        assert_eq!(stale_resp.status(), StatusCode::ACCEPTED);
        let stale_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(stale_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(stale_json["repo"], "acme/adm");
        assert_eq!(stale_json["cleared_seen_keys"], 0);
        poller.poll_repo("acme/adm").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 1);

        // Matching admin rerun (with head_sha omitted) clears seen state and triggers fresh run!
        let ok_resp = post_rerun(
            app.clone(),
            Some("adm-tok"),
            "127.0.0.1:8080",
            None,
            r#"{"repo":"acme/adm","pr_number":42}"#,
        )
        .await;
        assert_eq!(ok_resp.status(), StatusCode::ACCEPTED);
        let ok_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(ok_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ok_json["status"], "accepted");
        assert_eq!(ok_json["pr_number"], 42);
        assert_eq!(ok_json["cleared_seen_keys"], 1);
        poller.poll_repo("acme/adm").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 2);
        assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 1);

        // Matching head_sha with uppercase hex clears and triggers re-run too
        let upper_sha = sha1.to_ascii_uppercase();
        let upper_resp = post_rerun(
            app,
            Some("adm-tok"),
            "127.0.0.1:8080",
            None,
            &format!(r#"{{"repo":"acme/adm","pr_number":42,"head_sha":"{upper_sha}"}}"#),
        )
        .await;
        assert_eq!(upper_resp.status(), StatusCode::ACCEPTED);
        let upper_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(upper_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(upper_json["head_sha"], sha1);
        assert_eq!(upper_json["cleared_seen_keys"], 1);
        poller.poll_repo("acme/adm").await.unwrap();
        assert_eq!(poller.telemetry.read().await.evaluated_prs.len(), 3);
        assert_eq!(poller.telemetry.read().await.manual_reruns_triggered, 2);
        srv.abort();
    }

    #[tokio::test]
    async fn wave_d1_get_run_status_includes_eval_verdicts() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let run = crate::engine::RunResult {
            run_id: "run-mcp-eval".into(),
            repo_id: "acme/eval".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 9,
            policy: sumex_policy::PolicyEvaluation {
                risk_level: sumex_policy::RiskLevel::Low,
                decision: sumex_policy::PolicyDecision::AutoMerge,
                violations: vec![],
                blast_radius_score: 0.05,
                blast_radius_contributors: vec![],
            },
            steps: vec![],
            diagnostics: vec![],
            eval_verdicts: vec![sumex_distill::EvalVerdict {
                eval_id: "doc-check".into(),
                model: "judge-2".into(),
                passed: false,
                score: 0.4,
                reasoning: "missing note".into(),
            }],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: Some("sha256:bundle".into()),
        };
        cas.upsert_run(&sumex_core::StoredRun {
            run_id: run.run_id.clone(),
            repo_id: run.repo_id.clone(),
            base_commit: run.base_commit.clone(),
            virtual_tree_hash: run.virtual_tree_hash.clone(),
            state: run.state.clone(),
            patch_to_feedback_ms: run.patch_to_feedback_ms,
            policy_json: serde_json::to_string(&run.policy).unwrap(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: run.provenance_cas_hash.clone(),
            provenance_bundle_cas_hash: run.provenance_bundle_cas_hash.clone().unwrap_or_default(),
            eval_verdicts_json: serde_json::to_string(&run.eval_verdicts).unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let val = match tools::dispatch_tool(
            &engine,
            "get_run_status",
            serde_json::json!({ "run_id": "run-mcp-eval" }),
        )
        .await
        {
            Ok(v) => v,
            Err(_) => panic!("get_run_status dispatch failed"),
        };
        assert_eq!(val["provenance_bundle_cas_hash"], "sha256:bundle");
        assert_eq!(val["eval_verdicts"].as_array().unwrap().len(), 1);
        assert_eq!(val["eval_verdicts"][0]["eval_id"], "doc-check");
        assert_eq!(val["eval_verdicts"][0]["model"], "judge-2");
        assert_eq!(val["eval_verdicts"][0]["passed"], false);
        assert_eq!(val["eval_verdicts"][0]["reasoning"], "missing note");
    }

    #[tokio::test]
    async fn issue_304_admin_github_rerun_branch_and_tag_and_validation() {
        use axum::routing::get;
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let repos_root = dir.path().join("repos");
        let repo_dir = repos_root.join("acme/ref");
        std::fs::create_dir_all(repo_dir.join(".sumex")).unwrap();
        std::fs::write(
            repo_dir.join(".sumex/pipeline.ts"),
            r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "ref-rerun",
  steps: [
    step("pm", { stage: "post_merge", command: ["true"], cache_policy: "disabled" }),
    step("rel", { stage: "release", command: ["true"], cache_policy: "disabled" })
  ]
});"#,
        )
        .unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .current_dir(&repo_dir)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "ci@sumex.dev"]);
        git(&["config", "user.name", "Sumex"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        git(&["tag", "v1.0.0"]);
        let sha = git(&["rev-parse", "HEAD"]);
        let s_br = sha.clone();
        let s_tg = sha.clone();

        let gh_app = Router::new()
            .route(
                "/repos/acme/ref",
                get(|| async { Json(json!({ "default_branch": "main" })) }),
            )
            .route("/repos/acme/ref/pulls", get(|| async { Json(json!([])) }))
            .route(
                "/repos/acme/ref/branches/main",
                get(move || {
                    let s = s_br.clone();
                    async move { Json(json!({ "commit": { "sha": s } })) }
                }),
            )
            .route(
                "/repos/acme/ref/tags",
                get(move || {
                    let s = s_tg.clone();
                    async move {
                        Json(json!([
                            { "name": "v1.0.0", "commit": { "sha": s } },
                            { "name": "v0.9.0", "commit": { "sha": s } }
                        ]))
                    }
                }),
            )
            .route(
                "/repos/acme/ref/check-runs",
                post(|| async { (StatusCode::CREATED, Json(json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/ref/check-runs/{id}",
                axum::routing::patch(|| async { (StatusCode::OK, Json(json!({ "id": 1 }))) }),
            )
            .route(
                "/repos/acme/ref/statuses/{sha}",
                post(|| async { (StatusCode::CREATED, Json(json!({}))) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, gh_app).await;
        });

        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("adm-tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let poller = Arc::new(GitHubPoller::new(
            crate::github::GitHubConfig {
                repos: vec!["acme/ref".into()],
                token: Some(format!("pat_{}", "r".repeat(20))),
                app_auth: None,
                poll_interval_secs: 60,
                api_base_url: format!("http://{addr}"),
                git_clone_base_url: repos_root.to_string_lossy().to_string(),
                mirrors_dir: dir.path().join("mirrors"),
                state_path: Some(dir.path().join("state.json")),
                seed_initial_refs: true,
                dry_run_status: false,
            },
            engine.clone(),
        ));
        let app = build_http_router(engine, Some(poller.clone()), None);
        let send = |body: &str| {
            let app = app.clone();
            let req = Request::post("/admin/github/rerun")
                .header("host", "127.0.0.1:8080")
                .header("content-type", "application/json")
                .header("authorization", "Bearer adm-tok")
                .body(Body::from(body.to_string()))
                .unwrap();
            async move { app.oneshot(req).await.unwrap() }
        };

        // Missing or ambiguous targets -> 400.
        for bad in [
            r#"{"repo":"acme/ref"}"#,
            r#"{"repo":"acme/ref","pr_number":1,"branch":"main"}"#,
            r#"{"repo":"acme/ref","branch":"main","tag":"v1.0.0"}"#,
            r#"{"repo":"acme/ref","branch":"--bad"}"#,
            r#"{"repo":"acme/ref","tag":"../bad"}"#,
            r#"{"repo":"acme/ref","branch":"main","head_sha":"--bad"}"#,
        ] {
            assert_eq!(
                send(bad).await.status(),
                StatusCode::BAD_REQUEST,
                "body={bad}"
            );
        }
        assert_eq!(
            send(r#"{"repo":"acme/unknown","branch":"main"}"#)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );

        // Initial poll seeds main and both tags (0 evaluated events).
        poller.poll_repo("acme/ref").await.unwrap();
        assert!(poller.telemetry.read().await.evaluated_events.is_empty());

        // Branch rerun clears cursor/failure and forces execution despite seed_initial_refs: true.
        let br_resp = send(r#"{"repo":"ACME/REF","branch":"main"}"#).await;
        assert_eq!(br_resp.status(), StatusCode::ACCEPTED);
        let br_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(br_resp.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(br_json["kind"], "branch");
        assert_eq!(br_json["reference"], "main");
        assert_eq!(br_json["cleared_seen_keys"], 1);
        poller.poll_repo("acme/ref").await.unwrap();
        assert!(
            poller
                .telemetry
                .read()
                .await
                .evaluated_events
                .iter()
                .any(|e| e.kind == "branch_push" && e.reference == "main")
        );

        // Tag rerun removes only v1.0.0 while keeping v0.9.0 seeded (so only v1.0.0 runs).
        let tg_resp = send(r#"{"repo":"acme/ref","tag":"v1.0.0"}"#).await;
        assert_eq!(tg_resp.status(), StatusCode::ACCEPTED);
        let tg_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(tg_resp.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(tg_json["kind"], "tag");
        assert_eq!(tg_json["reference"], "v1.0.0");
        assert_eq!(tg_json["cleared_seen_keys"], 1);
        poller.poll_repo("acme/ref").await.unwrap();
        let events = poller.telemetry.read().await.evaluated_events.clone();
        assert!(
            events
                .iter()
                .any(|e| e.kind == "release_tag" && e.reference == "v1.0.0")
        );
        assert!(
            !events
                .iter()
                .any(|e| e.kind == "release_tag" && e.reference == "v0.9.0")
        );

        srv.abort();
    }

    #[tokio::test]
    async fn issue_308_get_run_status_omits_empty_bundle_and_eval_verdicts() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let run = crate::engine::RunResult {
            run_id: "run-mcp-empty".into(),
            repo_id: "acme/empty".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "sha256:vt".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 4,
            policy: sumex_policy::PolicyEvaluation {
                risk_level: sumex_policy::RiskLevel::Low,
                decision: sumex_policy::PolicyDecision::AutoMerge,
                violations: vec![],
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
            },
            steps: vec![],
            diagnostics: vec![],
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:prov".into(),
            provenance_bundle_cas_hash: None,
        };
        cas.upsert_run(&sumex_core::StoredRun {
            run_id: run.run_id.clone(),
            repo_id: run.repo_id.clone(),
            base_commit: run.base_commit.clone(),
            virtual_tree_hash: run.virtual_tree_hash.clone(),
            state: run.state.clone(),
            patch_to_feedback_ms: run.patch_to_feedback_ms,
            policy_json: serde_json::to_string(&run.policy).unwrap(),
            steps_json: "[]".into(),
            diagnostics_json: "[]".into(),
            provenance_cas_hash: run.provenance_cas_hash.clone(),
            provenance_bundle_cas_hash: String::new(),
            eval_verdicts_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(sumex_runner::LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let val = match tools::dispatch_tool(
            &engine,
            "get_run_status",
            serde_json::json!({ "run_id": "run-mcp-empty" }),
        )
        .await
        {
            Ok(v) => v,
            Err(_) => panic!("get_run_status dispatch failed"),
        };
        assert!(val.get("provenance_bundle_cas_hash").is_none(), "{val}");
        assert!(val.get("eval_verdicts").is_none(), "{val}");
        assert!(val.get("inline_diagnostics").is_none(), "{val}");
    }

    #[tokio::test]
    async fn issue_299_kills_mcp_rate_limiter_sse_concurrency_and_finops_since_zero() {
        // 1. HttpRateLimiter::allow refill arithmetic (+ -> -, * -> /).
        let limiter = HttpRateLimiter::new(10, 2);
        assert!(limiter.allow());
        assert!(limiter.allow());
        assert!(!limiter.allow());
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(limiter.allow());

        // 2. require_bearer_middleware SSE concurrency bypass (all 4 mutants on line 134).
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some("adm-tok".into()),
            audit,
            None,
            SecretVault::new(),
        ));
        let mw_state = HttpState {
            engine: engine.clone(),
            github_poller: None,
            scheduler: None,
            rate_limiter: HttpRateLimiter::new(100, 100),
            compiler_cache_rate_limiter: HttpRateLimiter::new(100, 100),
            ui_rate_limiter: HttpRateLimiter::new(100, 100),
            http_concurrency: Arc::new(tokio::sync::Semaphore::new(0)),
            ui_concurrency: Arc::new(tokio::sync::Semaphore::new(8)),
            compiler_cache_concurrency: Arc::new(tokio::sync::Semaphore::new(64)),
            sse_semaphore: Arc::new(tokio::sync::Semaphore::new(10)),
            sse_idle_timeout: Duration::from_secs(5),
        };
        let mw_app = Router::new()
            .route("/runs/run_1/events", get(|| async { StatusCode::OK }))
            .route(
                "/mcp",
                get(|| async { StatusCode::OK }).post(|| async { StatusCode::OK }),
            )
            .route("/api/v1/finops", get(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(
                mw_state,
                require_bearer_middleware,
            ));

        let send = |app: &Router, method: axum::http::Method, uri: &str| {
            let app = app.clone();
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("host", "127.0.0.1:8080")
                .header("authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap();
            async move { app.oneshot(req).await.unwrap() }
        };

        assert_eq!(
            send(&mw_app, axum::http::Method::GET, "/runs/run_1/events")
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            send(&mw_app, axum::http::Method::GET, "/mcp")
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            send(&mw_app, axum::http::Method::POST, "/mcp")
                .await
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            send(&mw_app, axum::http::Method::GET, "/api/v1/finops")
                .await
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // 3. get_finops_summary rejects negative since_ms while allowing since_ms=0.
        let app = build_http_router(engine, None, None);
        assert_eq!(
            send(&app, axum::http::Method::GET, "/finops?since_ms=0")
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            send(&app, axum::http::Method::GET, "/finops?since_ms=-1")
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn issue_358_unauth_host_dns_rebinding_queue_dto_and_batch_cap() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let secret_val = format!("ghp_{}", "q".repeat(36));
        let mut vault = SecretVault::new();
        vault.insert("QUEUE_SEC", &secret_val);

        // 1. Unauthenticated router with strict_loopback_host=false & empty allowed_hosts
        //    must still reject non-loopback Host (DNS rebinding bypass) on protected routes.
        let unauth_eng = Arc::new(
            SumexEngine::new(
                cas.clone(),
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                vault,
            )
            .with_http_security(crate::engine::HttpSecurityConfig {
                strict_loopback_host: false,
                allowed_hosts: vec![],
                ..crate::engine::HttpSecurityConfig::default()
            }),
        );
        let unauth_app = build_http_router(unauth_eng.clone(), None, None);

        for (method, path) in [
            (axum::http::Method::GET, "/runs"),
            (axum::http::Method::GET, "/ui"),
            (axum::http::Method::GET, "/metrics"),
            (axum::http::Method::GET, "/finops"),
            (axum::http::Method::GET, "/cluster/status"),
            (axum::http::Method::GET, "/queue"),
            (axum::http::Method::POST, "/mcp"),
        ] {
            let mut b = Request::builder()
                .method(method.clone())
                .uri(path)
                .header("host", "evil.attacker.example:8080");
            let body = if method == axum::http::Method::POST {
                b = b.header("content-type", "application/json");
                Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
            } else {
                Body::empty()
            };
            assert_eq!(
                unauth_app
                    .clone()
                    .oneshot(b.body(body).unwrap())
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN,
                "expected 403 for DNS rebinding Host on unauth {method} {path}"
            );
        }

        for good_host in ["127.0.0.1:8080", "localhost:8080"] {
            let resp = unauth_app
                .clone()
                .oneshot(
                    Request::get("/runs")
                        .header("host", good_host)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "host={good_host}");
        }

        // Unauthenticated router with explicit allowed_hosts permits allowlisted host, rejects others.
        let unauth_allow_eng = Arc::new(
            SumexEngine::new(
                cas.clone(),
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                AuditLog::open(dir.path().join("audit2.jsonl")).unwrap(),
                None,
                SecretVault::new(),
            )
            .with_http_security(crate::engine::HttpSecurityConfig {
                strict_loopback_host: false,
                allowed_hosts: vec!["ci.internal".into()],
                ..crate::engine::HttpSecurityConfig::default()
            }),
        );
        let unauth_allow_app = build_http_router(unauth_allow_eng, None, None);
        assert_eq!(
            unauth_allow_app
                .clone()
                .oneshot(
                    Request::get("/runs")
                        .header("host", "ci.internal:8080")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            unauth_allow_app
                .oneshot(
                    Request::get("/runs")
                        .header("host", "evil.attacker.example:8080")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // Authenticated router with strict_loopback_host=false & empty allowed_hosts keeps PodIP/Service compat.
        let auth_eng = Arc::new(
            SumexEngine::new(
                cas.clone(),
                Arc::new(LocalIsolatedRunner),
                None,
                Some("tok-358".into()),
                AuditLog::open(dir.path().join("audit3.jsonl")).unwrap(),
                None,
                SecretVault::new(),
            )
            .with_http_security(crate::engine::HttpSecurityConfig {
                strict_loopback_host: false,
                allowed_hosts: vec![],
                ..crate::engine::HttpSecurityConfig::default()
            }),
        );
        let auth_app = build_http_router(auth_eng, None, None);
        assert_eq!(
            auth_app
                .oneshot(
                    Request::get("/runs")
                        .header("host", "sumex-control-plane.svc:8080")
                        .header("authorization", "Bearer tok-358")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // 2. GET /queue projects to metadata-only redacted DTO (no unified_diff / extra_files / secret).
        unauth_eng
            .merge_queue
            .lock()
            .unwrap()
            .enqueue(sumex_core::QueuedPatch {
                patch_id: "P358".into(),
                repo_id: format!("org/{secret_val}"),
                base_commit: "deadbeef".into(),
                touched_paths: vec![format!("src/{secret_val}.rs")],
                unified_diff: format!("+let k = \"{secret_val}\";\n"),
                extra_files: vec![sumex_core::FileDelta {
                    path: format!("extra/{secret_val}.txt"),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: secret_val.as_bytes().to_vec(),
                    mode: None,
                }],
                status: sumex_core::QueueItemStatus::Pending,
            });
        let q_resp = unauth_app
            .clone()
            .oneshot(
                Request::get("/queue")
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(q_resp.status(), StatusCode::OK);
        let q_bytes = axum::body::to_bytes(q_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let q_text = String::from_utf8(q_bytes.to_vec()).unwrap();
        assert!(
            !q_text.contains(&secret_val),
            "GET /queue leaked raw secret: {q_text}"
        );
        let q_json: Value = serde_json::from_str(&q_text).unwrap();
        let item = &q_json["active"][0];
        assert_eq!(item["patch_id"], "P358");
        assert_eq!(item["repo_id"], "org/[REDACTED_BY_SUMEX]");
        assert_eq!(item["base_commit"], "deadbeef");
        assert_eq!(item["status"], "PENDING");
        assert_eq!(item["touched_paths"], json!(["src/[REDACTED_BY_SUMEX].rs"]));
        assert!(item.get("unified_diff").is_none());
        assert!(item.get("extra_files").is_none());

        // 3. Batch response byte accumulation boundary checks.
        assert_eq!(jsonrpc::MAX_JSONRPC_BATCH_RESPONSE_BYTES, 4_194_304);
        let mut acc: usize = 2;
        assert!(jsonrpc::accumulate_batch_response_bytes(&mut acc, 10, 20));
        assert_eq!(acc, 12); // first item: no comma separator
        assert!(!jsonrpc::accumulate_batch_response_bytes(&mut acc, 8, 20));
        assert_eq!(acc, 12); // unchanged on reject (12 + 1 comma + 8 = 21 > 20)
        assert!(jsonrpc::accumulate_batch_response_bytes(&mut acc, 7, 20));
        assert_eq!(acc, 20); // exact max_bytes succeeds (12 + 1 comma + 7 = 20)

        // Small batch cap stops immediately with -32000.
        let ping_batch = vec![
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        ];
        let small_err = jsonrpc::process_jsonrpc_batch(&unauth_eng, ping_batch, 40)
            .await
            .unwrap_err();
        assert_eq!(small_err["error"]["code"], -32000);

        // 4. End-to-end HTTP POST /mcp batch of 3 clamped get_step_logs (> 1 MiB log -> ~2 MiB each)
        //    trips the 4 MiB aggregate batch cap and returns 413 PAYLOAD_TOO_LARGE.
        let huge_log = "x".repeat(crate::engine::MAX_STEP_LOGS_MAX_TOKENS * 4 + 256);
        let raw_hash = cas.put_blob(huge_log.as_bytes()).await.unwrap();
        let step_res = crate::engine::RunStepResult {
            step_id: "big".into(),
            state: "PASSED".into(),
            cache_hit: "NONE".into(),
            duration_ms: 1,
            exit_code: 0,
            flaky_detected: false,
            raw_log_cas_hash: raw_hash,
            runner_backend: "local".into(),
            vm_boot_ms: 0,
            worker_id: None,
            l1_cache_hits: 0,
            blobs_fetched: 0,
            output_digests: vec![],
            advisory: false,
            queue_wait_ms: 0,
        };
        cas.upsert_run(&sumex_core::StoredRun {
            run_id: "run_big".into(),
            repo_id: "repo".into(),
            base_commit: "HEAD".into(),
            virtual_tree_hash: "v".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 1,
            policy_json: serde_json::to_string(&sumex_policy::PolicyEvaluation {
                risk_level: sumex_policy::RiskLevel::Low,
                decision: sumex_policy::PolicyDecision::AutoMerge,
                violations: vec![],
                blast_radius_score: 0.0,
                blast_radius_contributors: vec![],
            })
            .unwrap(),
            steps_json: serde_json::to_string(&vec![step_res]).unwrap(),
            diagnostics_json: "[]".into(),
            ..Default::default()
        })
        .await
        .unwrap();

        let big_batch = json!([
            { "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "get_step_logs", "arguments": { "run_id": "run_big", "step_id": "big", "max_tokens": 9999999 } } },
            { "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "get_step_logs", "arguments": { "run_id": "run_big", "step_id": "big", "max_tokens": 9999999 } } },
            { "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "get_step_logs", "arguments": { "run_id": "run_big", "step_id": "big", "max_tokens": 9999999 } } }
        ]);
        let batch_resp = unauth_app
            .oneshot(
                Request::post("/mcp")
                    .header("host", "127.0.0.1:8080")
                    .header("content-type", "application/json")
                    .body(Body::from(big_batch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(batch_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let batch_err: Value = serde_json::from_slice(
            &axum::body::to_bytes(batch_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(batch_err["error"]["code"], -32000);
    }

    #[tokio::test]
    async fn issue_362_sse_replays_async_history_and_emits_heartbeat_while_active() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("data")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).unwrap();
        let sec = crate::engine::HttpSecurityConfig {
            strict_loopback_host: true,
            allowed_hosts: vec![],
            allowed_origins: vec![],
            expected_scheme: "http".into(),
            rate_limit_per_sec: 100,
            rate_limit_burst: 100,
            compiler_cache_rate_limit_per_sec: 600,
            compiler_cache_rate_limit_burst: 1200,
            ui_rate_limit_per_sec: 30,
            ui_rate_limit_burst: 60,
            max_http_concurrency: 16,
            max_ui_concurrency: 32,
            max_sse_connections: 8,
            sse_idle_timeout: Duration::from_millis(60),
        };
        let engine = Arc::new(
            SumexEngine::new(
                cas,
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_http_security(sec),
        );
        let app = build_http_router(engine.clone(), None, None);

        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "sse-hb",
  steps: [step("slow", { cache_policy: "disabled", command: ["sleep", "0.25"] })]
});"#;
        let sub = crate::engine::PatchSubmission {
            repo_id: "acme/sse".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![sumex_core::FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: sumex_core::FileDeltaOp::Upsert,
                content: pipeline.as_bytes().to_vec(),
                mode: None,
            }],
            actor: sumex_policy::AuditActor {
                kind: "AGENT".into(),
                identity: "bot-sse".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![sumex_core::Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        };

        // 1. GET /runs/{run_id}/events replays buffered step_started, emits heartbeat across 60ms idle, and completes.
        let accepted = engine.submit_patch_async(sub, 8).await.unwrap();
        let (_h, mut wait_rx) = engine.subscribe_async_run(&accepted.run_id).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(ev) = wait_rx.recv().await
                    && matches!(
                        ev.payload,
                        Some(crate::engine::pb::run_event::Payload::StepStarted(_))
                    )
                {
                    break;
                }
            }
        })
        .await
        .expect("step_started must be buffered before opening SSE");
        let resp = app
            .clone()
            .oneshot(
                Request::get(format!("/runs/{}/events", accepted.run_id))
                    .header("host", "127.0.0.1:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            body.contains("event: step_started"),
            "SSE must replay buffered step_started history: {body}"
        );
        assert!(
            body.contains("event: heartbeat"),
            "SSE must emit heartbeat when idle_timeout elapses while run is active: {body}"
        );
        assert!(
            body.contains("event: run_completed") && body.contains("PASSED"),
            "SSE must deliver terminal run_completed event: {body}"
        );

        // 2. POST /mcp Accept: text/event-stream submit_patch keeps alive with progress notifications.
        let rpc = json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": {
                "_meta": { "progressToken": "tok-362" },
                "name": "submit_patch",
                "arguments": {
                    "repo_id": "acme/sse-mcp",
                    "base_commit": "HEAD",
                    "unified_diff": "",
                    "extra_files": [{
                        "path": ".sumex/pipeline.ts",
                        "op": "upsert",
                        "content_utf8": pipeline
                    }],
                    "actor_kind": "AGENT",
                    "actor_identity": "bot-sse"
                }
            }
        });
        let mcp_resp = app
            .oneshot(
                Request::post("/mcp")
                    .header("host", "127.0.0.1:8080")
                    .header("accept", "text/event-stream")
                    .header("content-type", "application/json")
                    .body(Body::from(rpc.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mcp_resp.status(), StatusCode::OK);
        let mcp_body = String::from_utf8(
            axum::body::to_bytes(mcp_resp.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            mcp_body.contains("run still in progress"),
            "MCP SSE must emit progress keepalive while run is active: {mcp_body}"
        );
        assert!(
            mcp_body.contains(r#""id":77"#) && mcp_body.contains("PASSED"),
            "MCP SSE must deliver final JSON-RPC result: {mcp_body}"
        );
    }
}
