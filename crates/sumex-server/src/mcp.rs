use crate::engine::{PatchSubmission, SumexEngine};
use crate::github::GitHubPoller;
use crate::scheduler::PipelineScheduler;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream;
use serde::Deserialize;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sumex_core::{FileDelta, FileDeltaOp};

const MAX_JSONRPC_BATCH_SIZE: usize = 32;

#[derive(Debug)]
struct TokenBucketState {
    tokens: f64,
    last_refill: Instant,
}

#[derive(Clone)]
pub struct HttpRateLimiter {
    rate_per_sec: f64,
    burst: f64,
    state: Arc<Mutex<TokenBucketState>>,
}

impl HttpRateLimiter {
    fn new(rate_per_sec: u32, burst: u32) -> Self {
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

    fn allow(&self) -> bool {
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
    rate_limiter: HttpRateLimiter,
    http_concurrency: Arc<tokio::sync::Semaphore>,
    sse_semaphore: Arc<tokio::sync::Semaphore>,
    sse_idle_timeout: Duration,
}

pub fn build_http_router(
    engine: Arc<SumexEngine>,
    github_poller: Option<Arc<GitHubPoller>>,
    scheduler: Option<Arc<PipelineScheduler>>,
) -> Router {
    let sec = engine.http_security().clone();
    let state = HttpState {
        engine,
        github_poller,
        scheduler,
        rate_limiter: HttpRateLimiter::new(sec.rate_limit_per_sec, sec.rate_limit_burst),
        http_concurrency: Arc::new(tokio::sync::Semaphore::new(sec.max_http_concurrency.max(1))),
        sse_semaphore: Arc::new(tokio::sync::Semaphore::new(sec.max_sse_connections.max(1))),
        sse_idle_timeout: sec.sse_idle_timeout,
    };
    let protected = Router::new()
        .route("/audit/verify", get(audit_verify))
        .route("/queue", get(queue_snapshot))
        .route("/github/status", get(github_status))
        .route("/scheduler/status", get(scheduler_status))
        .route("/cluster/status", get(cluster_status))
        .route("/metrics", get(get_metrics_prometheus))
        .route("/finops", get(get_finops_summary))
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
    if !state.engine.verify_bearer(auth) {
        return Err(StatusCode::UNAUTHORIZED);
    }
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

fn is_loopback_name(host: &str) -> bool {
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

fn extract_host_name(raw_host: &str) -> Result<String, StatusCode> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '@' | '\\'))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let parsed =
        reqwest::Url::parse(&format!("http://{trimmed}")).map_err(|_| StatusCode::FORBIDDEN)?;
    parsed
        .host_str()
        .map(|h| {
            h.strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(h)
                .to_ascii_lowercase()
        })
        .ok_or(StatusCode::FORBIDDEN)
}

fn validate_origin_and_host(
    headers: &HeaderMap,
    cfg: &crate::engine::HttpSecurityConfig,
) -> Result<(), StatusCode> {
    let request_host = if let Some(hv) = headers.get("host") {
        let raw = hv.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
        let hostname = extract_host_name(raw)?;
        let allowed_host = cfg.allowed_hosts.iter().any(|h| {
            h.trim()
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(h.trim())
                .eq_ignore_ascii_case(&hostname)
        });
        if cfg.strict_loopback_host && !is_loopback_name(&hostname) && !allowed_host {
            return Err(StatusCode::FORBIDDEN);
        }
        if !cfg.strict_loopback_host && !cfg.allowed_hosts.is_empty() && !allowed_host {
            return Err(StatusCode::FORBIDDEN);
        }
        Some(hostname)
    } else {
        None
    };

    if let Some(ov) = headers.get("origin") {
        let raw_origin = ov.to_str().map_err(|_| StatusCode::FORBIDDEN)?.trim();
        let parsed = reqwest::Url::parse(raw_origin).map_err(|_| StatusCode::FORBIDDEN)?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(StatusCode::FORBIDDEN);
        }
        let origin_host = parsed
            .host_str()
            .map(|h| {
                h.strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(h)
                    .to_ascii_lowercase()
            })
            .ok_or(StatusCode::FORBIDDEN)?;
        let norm_origin = raw_origin.trim_end_matches('/').to_ascii_lowercase();
        let explicitly_allowed = cfg.allowed_origins.iter().any(|a| {
            let trimmed = a.trim().trim_end_matches('/').to_ascii_lowercase();
            trimmed == norm_origin || trimmed == origin_host
        });
        let same_origin = request_host
            .as_deref()
            .is_some_and(|rh| rh.eq_ignore_ascii_case(&origin_host));
        let loopback_ok =
            is_loopback_name(&origin_host) && request_host.as_deref().is_none_or(is_loopback_name);
        if !explicitly_allowed && !same_origin && !loopback_ok {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(())
}

async fn healthz() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "sumex-server",
        "version": env!("CARGO_PKG_VERSION")
    }))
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
        Err(e) => Ok(Json(json!({
            "valid": false,
            "error": state.engine.redact_str(&e.to_string())
        }))),
    }
}

async fn queue_snapshot(State(state): State<HttpState>) -> Json<Value> {
    let (active, merged, rejected) = {
        let mq = state
            .engine
            .merge_queue
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        mq.snapshot()
    };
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

#[derive(Debug, Deserialize)]
struct FinOpsQuery {
    repo_id: Option<String>,
    since_ms: Option<i64>,
}

async fn get_metrics_prometheus(State(state): State<HttpState>) -> Response {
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

async fn get_finops_summary(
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

fn pb_run_state_str(state: i32) -> &'static str {
    use crate::engine::pb::RunState;
    match RunState::try_from(state) {
        Ok(RunState::Queued) => "QUEUED",
        Ok(RunState::Running) => "RUNNING",
        Ok(RunState::Passed) => "PASSED",
        Ok(RunState::Failed) => "FAILED",
        Ok(RunState::BlockedByPolicy) => "BLOCKED_BY_POLICY",
        Ok(RunState::Cancelled) => "CANCELLED",
        Ok(RunState::Unspecified) | Err(_) => "UNSPECIFIED",
    }
}

fn pb_cache_hit_str(hit: i32) -> &'static str {
    use crate::engine::pb::CacheHitKind;
    match CacheHitKind::try_from(hit) {
        Ok(CacheHitKind::CacheHitExactCas) => "EXACT_CAS",
        Ok(CacheHitKind::CacheHitAstEarlyCutoff) => "AST_EARLY_CUTOFF",
        Ok(CacheHitKind::CacheHitNone) | Err(_) => "NONE",
    }
}

fn normalize_policy_decision_str(raw: &str) -> &str {
    match raw {
        "HUMANREVIEWREQUIRED" => "HUMAN_REVIEW_REQUIRED",
        "AUTOMERGE" => "AUTO_MERGE",
        other => other,
    }
}

fn pb_policy_to_json(p: &crate::engine::pb::PolicySummary) -> Value {
    json!({
        "risk_level": p.risk_level,
        "decision": normalize_policy_decision_str(&p.decision),
        "violations": p.violations,
        "blast_radius_score": p.blast_radius_score,
    })
}

fn pb_step_to_json(s: &crate::engine::pb::StepSummary) -> Value {
    json!({
        "step_id": s.step_id,
        "state": pb_run_state_str(s.state),
        "cache_hit": pb_cache_hit_str(s.cache_hit),
        "duration_ms": s.duration_ms,
        "exit_code": s.exit_code,
        "flaky_detected": s.flaky_detected,
        "raw_log_cas_hash": s.raw_log_cas_hash,
        "runner_backend": s.runner_backend,
        "vm_boot_ms": s.vm_boot_ms,
        "worker_id": (!s.worker_id.is_empty()).then_some(&s.worker_id),
        "l1_cache_hits": s.l1_cache_hits,
        "blobs_fetched": s.blobs_fetched,
    })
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
                "decision": p.policy.as_ref().map(|x| normalize_policy_decision_str(&x.decision)).unwrap_or(""),
                "risk_level": p.policy.as_ref().map(|x| x.risk_level.as_str()).unwrap_or(""),
            }),
        ),
        Payload::RunCompleted(c) => (
            "run_completed",
            json!({
                "run_id": ev.run_id,
                "state": pb_run_state_str(c.final_state),
                "patch_to_feedback_ms": c.patch_to_feedback_ms,
                "provenance_cas_hash": c.provenance_cas_hash,
                "policy": c.policy.as_ref().map(pb_policy_to_json),
                "steps": c.steps.iter().map(pb_step_to_json).collect::<Vec<_>>(),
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

fn is_terminal_run_state(state: &str) -> bool {
    matches!(
        state,
        "PASSED" | "FAILED" | "BLOCKED_BY_POLICY" | "CANCELLED"
    )
}

fn run_completed_sse_event(run: &crate::engine::RunResult) -> Event {
    let ev = crate::engine::run_result_to_completed_event(run);
    let data = run_event_to_sse(&ev)
        .map(|(_, d)| d)
        .unwrap_or_else(|| "{}".to_string());
    Event::default().event("run_completed").data(data)
}

async fn stream_run_events_sse(
    State(state): State<HttpState>,
    Path(run_id): Path<String>,
) -> Result<Response, StatusCode> {
    let sse_permit = state
        .sse_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let idle_timeout = state.sse_idle_timeout;
    if let Some(rx) = state.engine.subscribe_events(&run_id).await {
        let engine = state.engine.clone();
        let shutdown_rx = engine.shutdown_rx();
        let sse_stream = stream::unfold(
            (
                rx,
                engine,
                run_id,
                false,
                sse_permit,
                idle_timeout,
                shutdown_rx,
            ),
            |(mut rx, engine, run_id, done, permit, idle_timeout, mut shutdown_rx)| async move {
                if done {
                    return None;
                }
                loop {
                    let recv_res = tokio::select! {
                        () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => return None,
                        res = tokio::time::timeout(idle_timeout, rx.recv()) => res,
                    };
                    match recv_res {
                        Err(_) => return None,
                        Ok(Ok(ev)) => {
                            let terminal = matches!(
                                ev.payload,
                                Some(crate::engine::pb::run_event::Payload::RunCompleted(_))
                            );
                            if let Some((ev_name, data)) = run_event_to_sse(&ev) {
                                let event = Event::default().event(ev_name).data(data);
                                return Some((
                                    Ok::<Event, Infallible>(event),
                                    (
                                        rx,
                                        engine,
                                        run_id,
                                        terminal,
                                        permit,
                                        idle_timeout,
                                        shutdown_rx,
                                    ),
                                ));
                            }
                        }
                        Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                            if let Ok(Some(run)) = engine.get_run(&run_id).await
                                && is_terminal_run_state(&run.state)
                            {
                                return Some((
                                    Ok::<Event, Infallible>(run_completed_sse_event(&run)),
                                    (rx, engine, run_id, true, permit, idle_timeout, shutdown_rx),
                                ));
                            }
                        }
                        Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                            if let Ok(Some(run)) = engine.get_run(&run_id).await
                                && is_terminal_run_state(&run.state)
                            {
                                return Some((
                                    Ok::<Event, Infallible>(run_completed_sse_event(&run)),
                                    (rx, engine, run_id, true, permit, idle_timeout, shutdown_rx),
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
        Ok(Some(run)) if is_terminal_run_state(&run.state) => {
            let sse_stream = stream::once(async move {
                let _permit = sse_permit;
                Ok::<Event, Infallible>(run_completed_sse_event(&run))
            });
            Ok(Sse::new(sse_stream)
                .keep_alive(KeepAlive::default())
                .into_response())
        }
        Ok(Some(_)) => Err(StatusCode::CONFLICT),
        Ok(None) => Err(StatusCode::NOT_FOUND),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn run_gc(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    if let Err(code) = validate_origin_and_host(&headers, state.engine.http_security()) {
        return code.into_response();
    }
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

async fn handle_mcp_sse(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Result<Sse<impl futures::Stream<Item = Result<Event, Infallible>>>, StatusCode> {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    if !state.engine.verify_bearer(auth) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    validate_origin_and_host(&headers, state.engine.http_security())?;
    let sse_permit = state
        .sse_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let idle_timeout = state.sse_idle_timeout;
    let shutdown_rx = state.engine.shutdown_rx();
    let sse_stream = stream::unfold(
        (true, sse_permit, idle_timeout, shutdown_rx),
        |(first, permit, timeout, mut shutdown_rx)| async move {
            if first {
                let ev = Event::default().event("endpoint").data("/mcp");
                Some((
                    Ok::<Event, Infallible>(ev),
                    (false, permit, timeout, shutdown_rx),
                ))
            } else {
                tokio::select! {
                    () = tokio::time::sleep(timeout) => {}
                    () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {}
                }
                drop(permit);
                None
            }
        },
    );
    Ok(Sse::new(sse_stream).keep_alive(
        KeepAlive::new()
            .interval(std::time::Duration::from_secs(15))
            .text("keepalive"),
    ))
}

async fn handle_mcp_post(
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

async fn process_jsonrpc_item(engine: &SumexEngine, raw: Value) -> Option<Value> {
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

fn ok_resp(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn err_resp(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

enum ToolDispatchError {
    InvalidParams(String),
    Overloaded(String),
    Execution(String),
}

fn optional_str_arg<'a>(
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

async fn dispatch_tool(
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
                .map_err(|e| ToolDispatchError::Execution(e.to_string()))?;
            serde_json::to_value(&summary).map_err(|e| ToolDispatchError::Execution(e.to_string()))
        }
        other => Err(ToolDispatchError::InvalidParams(format!(
            "unknown MCP tool: {other}"
        ))),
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
                    "max_diagnostics": { "type": "integer", "minimum": 0, "default": 10 }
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
            ("GET", "/metrics", None),
            ("GET", "/finops", None),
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
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let replay_text = String::from_utf8(
            axum::body::to_bytes(replay_resp.into_body(), usize::MAX)
                .await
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
                        decision: "HUMANREVIEWREQUIRED".into(),
                        violations: vec!["PIPELINE_MODIFIED_BY_AGENT".into()],
                        blast_radius_score: 0.5,
                    }),
                    provenance_cas_hash: replay_json["provenance_cas_hash"]
                        .as_str()
                        .unwrap_or("")
                        .to_string(),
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
            rate_limit_per_sec: 1,
            rate_limit_burst: 20,
            max_http_concurrency: 16,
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
}
