// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn issue_165_red_k8s_claim_guard_cleanup_on_5xx_and_reset_vs_disarm_on_4xx() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let post_status = Arc::new(AtomicU32::new(500));
    let delete_calls = Arc::new(AtomicU32::new(0));
    let ps = post_status.clone();
    let dc = delete_calls.clone();

    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            post(move || {
                let ps = ps.clone();
                async move {
                    let code = StatusCode::from_u16(ps.load(Ordering::SeqCst) as u16).unwrap();
                    (code, Json(json!({ "message": "boom" })))
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            delete(move || {
                let dc = dc.clone();
                async move {
                    dc.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, Json(json!({ "status": "Success" })))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let k8s = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{addr}"),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(1),
            worker_auth_token: None,
        },
        registry.clone(),
    )
    .unwrap();

    let step = mk_step("claim", vec!["true"]);
    // 500 Internal Server Error -> must NOT disarm; cleanup DELETE must run!
    assert!(k8s.execute_step(dir.path(), &step).await.is_err());
    assert_eq!(
        delete_calls.load(Ordering::SeqCst),
        1,
        "HTTP 500 on SandboxClaim POST must run cleanup DELETE"
    );

    // Definitive 422 / 403 / 400 -> must disarm without extra DELETE!
    for code in [400u32, 403, 422] {
        post_status.store(code, Ordering::SeqCst);
        assert!(k8s.execute_step(dir.path(), &step).await.is_err());
    }
    assert_eq!(
        delete_calls.load(Ordering::SeqCst),
        1,
        "definitive 4xx must disarm without DELETE"
    );

    // Mid-stream transport reset (EOF after partial HTTP write without headers) -> must run cleanup DELETE!
    let reset_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reset_addr = reset_listener.local_addr().unwrap();
    let reset_deletes = Arc::new(AtomicU32::new(0));
    let rd = reset_deletes.clone();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = reset_listener.accept().await {
            let rd = rd.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("DELETE ") {
                    rd.fetch_add(1, Ordering::SeqCst);
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                        .await;
                } else {
                    // Drop immediately after reading POST request without sending HTTP status -> hyper IncompleteMessage error
                    let _ = s.shutdown().await;
                }
            });
        }
    });
    let k8s_reset = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{reset_addr}"),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(1),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap();
    assert!(k8s_reset.execute_step(dir.path(), &step).await.is_err());
    assert_eq!(
        reset_deletes.load(Ordering::SeqCst),
        1,
        "transport EOF after POST must leave SandboxClaimGuard armed for DELETE"
    );
}

#[tokio::test]
async fn issue_204_k8s_claim_labels_reaper_and_drop_cleanup_drain() {
    use axum::extract::{Path as AxumPath, State};
    use axum::http::StatusCode;
    use axum::routing::{delete, post};
    use axum::{Json, Router};

    #[derive(Clone, Default)]
    struct MockK8s {
        created_bodies: Arc<tokio::sync::Mutex<Vec<Value>>>,
        deleted_names: Arc<tokio::sync::Mutex<Vec<String>>>,
    }
    let st = MockK8s::default();
    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
            post(
                |State(s): State<MockK8s>, Json(body): Json<Value>| async move {
                    s.created_bodies.lock().await.push(body);
                    (StatusCode::CREATED, Json(json!({})))
                },
            )
            .get(|| async move {
                Json(json!({
                    "items": [
                        {
                            "metadata": {
                                "name": "sumex-claim-expired",
                                "annotations": {
                                    "sumex.dev/created-at-unix-secs": "100",
                                    "sumex.dev/ttl-secs": "50"
                                }
                            }
                        },
                        {
                            "metadata": {
                                "name": "sumex-claim-active",
                                "annotations": {
                                    "sumex.dev/created-at-unix-secs": "1900",
                                    "sumex.dev/ttl-secs": "500"
                                }
                            }
                        },
                        {
                            "metadata": {
                                "name": "INVALID_NAME"
                            }
                        }
                    ]
                }))
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
            delete(
                |State(s): State<MockK8s>, AxumPath(name): AxumPath<String>| async move {
                    s.deleted_names.lock().await.push(name);
                    (StatusCode::OK, Json(json!({})))
                },
            ),
        )
        .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{addr}"),
            namespace: "ci".to_string(),
            warm_pool: "warm-pool".to_string(),
            bearer_token: "dummy-k8s-val".to_string(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".to_string(),
            claim_timeout: Duration::from_secs(2),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap()
    .with_owner_id("cp-test-1")
    .unwrap()
    .with_claim_ttl_secs(120);

    let mut guard = SandboxClaimGuard::new(
        runner.client.clone(),
        runner.claim_item_url("sumex-claim-drop"),
        runner.tokens.clone(),
        "sumex-claim-drop".into(),
    )
    .with_cleanup_tasks(runner.cleanup_tasks.clone());
    runner
        .create_claim_guarded("sumex-claim-drop", &mut guard)
        .await
        .unwrap();
    drop(guard);
    assert_eq!(runner.drain_claim_cleanups(Duration::from_secs(2)).await, 1);

    let bodies = st.created_bodies.lock().await;
    assert_eq!(
        bodies[0]["metadata"]["labels"]["app.kubernetes.io/managed-by"],
        "sumex-server"
    );
    assert_eq!(
        bodies[0]["metadata"]["labels"]["sumex.dev/control-plane"],
        "cp-test-1"
    );
    assert_eq!(
        bodies[0]["metadata"]["labels"]["sumex.dev/warm-pool"],
        "warm-pool"
    );
    assert_eq!(
        bodies[0]["metadata"]["annotations"]["sumex.dev/ttl-secs"],
        "120"
    );
    drop(bodies);

    let reaped = runner.reap_orphaned_claims(2000).await.unwrap();
    assert_eq!(reaped, 1);
    let deleted = st.deleted_names.lock().await.clone();
    assert_eq!(deleted, vec!["sumex-claim-drop", "sumex-claim-expired"]);
}

#[tokio::test]
async fn issue_204_connect_ephemeral_worker_uses_exponential_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = sock.local_addr().unwrap();

    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: "http://127.0.0.1:1".into(),
            namespace: "default".into(),
            warm_pool: "pool".into(),
            bearer_token: format!("tok_{}", "e".repeat(24)),
            token_file: None,
            ca_cert_pem: None,
            worker_port: addr.port(),
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(3),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap();

    let bind_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(320)).await;
        let listener = sock.listen(16).unwrap();
        let _ = listener.accept().await;
    });
    let t0 = Instant::now();
    let client = runner
        .connect_ephemeral_worker(&addr.ip().to_string())
        .await;
    let elapsed = t0.elapsed();
    assert!(
        client.is_ok(),
        "expected delayed listener connect to succeed"
    );
    assert!(
        elapsed >= Duration::from_millis(250),
        "expected backoff wait past old 200ms limit, elapsed={elapsed:?}"
    );
    bind_task.abort();
}

#[tokio::test]
async fn issue_226_pool_b_unreconciled_fast_fail_and_circuit_breaker() {
    use super::k8s_sandbox::is_claim_status_reconciled;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. is_claim_status_reconciled matrix.
    for empty in [
        json!({}),
        json!({ "status": null }),
        json!({ "status": {} }),
        json!({ "status": { "conditions": [] } }),
        json!({ "status": { "sandbox": { "name": "   ", "podIPs": [] } } }),
    ] {
        assert!(
            !is_claim_status_reconciled(&empty),
            "expected unreconciled for {empty}"
        );
    }
    for reconciled in [
        json!({ "status": { "conditions": [{ "type": "Ready", "status": "False" }] } }),
        json!({ "status": { "sandbox": { "name": "sb-1" } } }),
        json!({ "status": { "phase": "Pending" } }),
        json!({ "status": { "ready": false } }),
        json!({ "status": { "generation": 1 } }),
    ] {
        assert!(
            is_claim_status_reconciled(&reconciled),
            "expected reconciled for {reconciled}"
        );
    }

    // Verify exponential backoff doubling and max_backoff clamping.
    let cb = super::k8s_sandbox::PoolBCircuitBreaker::new(
        2,
        Duration::from_secs(10),
        Duration::from_secs(25),
    );
    let t_cb = std::time::Instant::now();
    assert!(!cb.record_failure(t_cb));
    assert!(cb.check_open(t_cb).is_ok());
    assert!(cb.record_failure(t_cb));
    let (f1, rem1) = cb.check_open(t_cb).unwrap_err();
    assert_eq!((f1, rem1), (2, Duration::from_secs(10)));
    assert!(cb.check_open(t_cb + Duration::from_secs(10)).is_ok());
    assert!(!cb.snapshot(t_cb + Duration::from_secs(10)).0);
    assert!(cb.record_failure(t_cb));
    let (f2, rem2) = cb.check_open(t_cb).unwrap_err();
    assert_eq!((f2, rem2), (3, Duration::from_secs(20)));
    assert!(cb.record_failure(t_cb));
    let (f3, rem3) = cb.check_open(t_cb).unwrap_err();
    assert_eq!((f3, rem3), (4, Duration::from_secs(25)));
    cb.record_success();
    assert!(!cb.snapshot(t_cb).0);
    assert_eq!(cb.snapshot(t_cb).1, 0);

    // Disabled breaker (threshold == 0) never opens.
    let disabled_cb = super::k8s_sandbox::PoolBCircuitBreaker::new(
        0,
        Duration::from_secs(10),
        Duration::from_secs(20),
    );
    assert!(!disabled_cb.record_failure(t_cb));
    assert!(disabled_cb.check_open(t_cb).is_ok());

    // 2. Unreconciled claim fast-fails well before claim_timeout and opens breaker after 2 failures.
    let posts = Arc::new(AtomicUsize::new(0));
    let deletes = Arc::new(AtomicUsize::new(0));
    let pending_gets = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(std::sync::Mutex::new("unreconciled"));
    let posts_c = posts.clone();
    let deletes_c = deletes.clone();
    let pending_gets_c = pending_gets.clone();
    let mode_c = mode.clone();

    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            post(move || {
                let posts_c = posts_c.clone();
                async move {
                    posts_c.fetch_add(1, Ordering::SeqCst);
                    (axum::http::StatusCode::CREATED, Json(json!({})))
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            get(move || {
                let mode_c = mode_c.clone();
                let pending_gets_c = pending_gets_c.clone();
                async move {
                    let m = *mode_c.lock().unwrap();
                    match m {
                        "unreconciled" => Json(json!({ "status": {} })),
                        "pending" => {
                            pending_gets_c.fetch_add(1, Ordering::SeqCst);
                            Json(json!({
                                "status": {
                                    "conditions": [{ "type": "Ready", "status": "False" }]
                                }
                            }))
                        }
                        _ => Json(json!({
                            "status": {
                                "conditions": [{ "type": "Ready", "status": "True" }],
                                "sandbox": { "name": "sb-ok", "podIPs": ["127.0.0.1"] }
                            }
                        })),
                    }
                }
            })
            .delete(move || {
                let deletes_c = deletes_c.clone();
                async move {
                    deletes_c.fetch_add(1, Ordering::SeqCst);
                    Json(json!({}))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let metrics = Arc::new(crate::metrics::MetricsRegistry::new());
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{addr}"),
            namespace: "ns".into(),
            warm_pool: "wp".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap()
    .with_unreconciled_grace_timeout(Duration::from_millis(80))
    .with_circuit_breaker(2, Duration::from_millis(120), Duration::from_secs(5));
    runner.attach_metrics(metrics.clone());
    runner.record_claim_ready_ms(42);

    let step = mk_step("s1", vec!["true"]);
    let t0 = std::time::Instant::now();
    let err1 = runner
        .execute_step(dir.path(), &step)
        .await
        .unwrap_err()
        .to_string();
    assert!(err1.contains("unreconciled"), "got: {err1}");
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert_eq!(runner.pool_b_snapshot().claims_in_flight, 0);
    assert!(!runner.pool_b_snapshot().circuit_breaker_open);
    assert_eq!(runner.pool_b_snapshot().consecutive_failures, 1);

    let err2 = runner
        .execute_step(dir.path(), &step)
        .await
        .unwrap_err()
        .to_string();
    assert!(err2.contains("unreconciled"), "got: {err2}");
    assert!(runner.pool_b_snapshot().circuit_breaker_open);
    assert_eq!(runner.pool_b_snapshot().consecutive_failures, 2);
    assert_eq!(posts.load(Ordering::SeqCst), 2);
    assert_eq!(deletes.load(Ordering::SeqCst), 2);

    // 3rd call must short-circuit with zero additional K8s API calls.
    let err3 = runner
        .execute_step(dir.path(), &step)
        .await
        .unwrap_err()
        .to_string();
    assert!(err3.contains("circuit breaker open"), "got: {err3}");
    assert_eq!(posts.load(Ordering::SeqCst), 2);

    // Reconciled-but-pending claim does NOT trip unreconciled fast-fail; respects claim_timeout.
    let pending_runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{addr}"),
            namespace: "ns".into(),
            warm_pool: "wp".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_millis(200),
            worker_auth_token: None,
        },
        Arc::new(WorkerRegistry::new(
            CasStore::open(dir.path().join("cas2")).await.unwrap(),
            30_000,
        )),
    )
    .unwrap()
    .with_unreconciled_grace_timeout(Duration::from_millis(40));
    pending_runner.attach_metrics(metrics.clone());
    *mode.lock().unwrap() = "pending";
    let perr = pending_runner
        .execute_step(dir.path(), &step)
        .await
        .unwrap_err()
        .to_string();
    assert!(perr.contains("did not become Ready"), "got: {perr}");
    let p_gets = pending_gets.load(Ordering::SeqCst);
    assert!(
        p_gets <= 10,
        "reconciled pending claim must not tight-spin after unreconciled grace (got {p_gets} GETs)"
    );

    let prom = metrics.render_prometheus(&sumex_core::FinOpsSummary::default());
    assert!(
        prom.contains(r#"sumex_pool_b_claim_errors_total{reason="unreconciled"} 2"#),
        "missing unreconciled metric in:\n{prom}"
    );
    assert!(
        prom.contains(r#"sumex_pool_b_claim_errors_total{reason="circuit_open"} 1"#),
        "missing circuit_open metric in:\n{prom}"
    );
    assert!(
        prom.contains(r#"sumex_pool_b_claim_errors_total{reason="timeout"} 1"#),
        "missing timeout metric in:\n{prom}"
    );
    assert!(
        prom.contains("sumex_pool_b_claim_ready_ms_sum 42"),
        "missing claim_ready_ms_sum metric in:\n{prom}"
    );

    // Half-open probe succeeds after backoff and closes circuit breaker.
    tokio::time::sleep(Duration::from_millis(140)).await;
    *mode.lock().unwrap() = "ready";
    let (sb_name, ip) = runner.wait_for_claim_pod_ip("c-ok").await.unwrap();
    assert_eq!((sb_name.as_str(), ip.as_str()), ("sb-ok", "127.0.0.1"));
    runner.circuit_breaker.record_success();
    assert!(!runner.pool_b_snapshot().circuit_breaker_open);
    assert_eq!(runner.pool_b_snapshot().consecutive_failures, 0);

    srv.abort();
}

#[tokio::test]
async fn issue_304_reaper_spares_live_claims_and_reaps_stale_owner_on_startup() {
    use axum::Router;
    use axum::extract::Path as AxumPath;
    use axum::routing::{delete, get};

    let deleted = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let del_c = Arc::clone(&deleted);
    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims",
            get(|| async {
                Json(serde_json::json!({
                    "items": [
                        {
                            "metadata": {
                                "name": "sumex-claim-live",
                                "labels": {
                                    "app.kubernetes.io/managed-by": "sumex-server",
                                    "sumex.dev/control-plane": "cp-old",
                                    "sumex.dev/warm-pool": "warm-pool"
                                },
                                "annotations": {
                                    "sumex.dev/created-at-unix-secs": "100",
                                    "sumex.dev/ttl-secs": "10"
                                }
                            }
                        },
                        {
                            "metadata": {
                                "name": "sumex-claim-foreign",
                                "labels": {
                                    "app.kubernetes.io/managed-by": "sumex-server",
                                    "sumex.dev/control-plane": "cp-old",
                                    "sumex.dev/warm-pool": "warm-pool"
                                },
                                "annotations": {
                                    "sumex.dev/created-at-unix-secs": "1990",
                                    "sumex.dev/ttl-secs": "3600"
                                }
                            }
                        },
                        {
                            "metadata": {
                                "name": "sumex-claim-own-fresh",
                                "labels": {
                                    "app.kubernetes.io/managed-by": "sumex-server",
                                    "sumex.dev/control-plane": "cp-cur",
                                    "sumex.dev/warm-pool": "warm-pool"
                                },
                                "annotations": {
                                    "sumex.dev/created-at-unix-secs": "1990",
                                    "sumex.dev/ttl-secs": "3600"
                                }
                            }
                        }
                    ]
                }))
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims/{name}",
            delete(move |AxumPath(name): AxumPath<String>| {
                let d = Arc::clone(&del_c);
                async move {
                    d.lock().await.push(name);
                    StatusCode::OK
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{addr}"),
            namespace: "sumex-system".into(),
            warm_pool: "warm-pool".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(2),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap()
    .with_owner_id("cp-cur")
    .unwrap();

    let mut live_guard = SandboxClaimGuard::new(
        runner.client.clone(),
        runner.claim_item_url("sumex-claim-live"),
        runner.tokens.clone(),
        "sumex-claim-live".into(),
    )
    .with_live_claims(Arc::clone(&runner.live_claim_names));

    // Regular reap spares live_claim_names and non-expired foreign claims.
    assert_eq!(runner.reap_orphaned_claims(2000).await.unwrap(), 0);
    // Startup reap deletes non-expired foreign-owner claim while sparing live and own-fresh.
    assert_eq!(
        runner.reap_orphaned_claims_on_startup(2000).await.unwrap(),
        1
    );
    assert_eq!(*deleted.lock().await, vec!["sumex-claim-foreign"]);

    live_guard.disarm();
    assert!(
        !runner
            .live_claim_names
            .lock()
            .unwrap()
            .contains("sumex-claim-live")
    );
    srv.abort();
}

#[tokio::test]
async fn issue_304_unready_ping_trips_circuit_breaker_and_existing_ping_retries_when_busy() {
    use axum::Router;
    use axum::routing::{get, post};
    use std::sync::atomic::AtomicU32;
    use tonic::transport::Server;

    struct FlakyPingWorker {
        ping_calls: Arc<AtomicU32>,
        ready_from_call: u32,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for FlakyPingWorker {
        async fn ping(
            &self,
            _req: tonic::Request<pb::WorkerPingRequest>,
        ) -> std::result::Result<tonic::Response<pb::WorkerPingResponse>, tonic::Status> {
            let n = self.ping_calls.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(tonic::Response::new(pb::WorkerPingResponse {
                worker_id: "w-flaky".into(),
                backend: "kata".into(),
                ready: n >= self.ready_from_call,
                kernel_release: "6.8".into(),
                max_slots: 2,
            }))
        }
        async fn execute_remote_step(
            &self,
            _req: tonic::Request<pb::ExecuteRemoteStepRequest>,
        ) -> std::result::Result<tonic::Response<pb::ExecuteRemoteStepResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
    }

    let ping_calls = Arc::new(AtomicU32::new(0));
    let w_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_addr = w_listener.local_addr().unwrap();
    let w_incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
    let w_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(FlakyPingWorker {
                    ping_calls: Arc::clone(&ping_calls),
                    ready_from_call: 2,
                }),
            )
            .serve_with_incoming(w_incoming)
            .await;
    });

    let w_ep =
        tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{}", w_addr.port()))
            .unwrap();
    let w_ch = w_ep.connect().await.unwrap();

    // K8s mock that returns pod ready with worker port pointing to an unready gRPC server.
    let unready_calls = Arc::new(AtomicU32::new(0));
    let u_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let u_port = u_listener.local_addr().unwrap().port();
    let u_incoming = tokio_stream::wrappers::TcpListenerStream::new(u_listener);
    let u_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(FlakyPingWorker {
                    ping_calls: Arc::clone(&unready_calls),
                    ready_from_call: u32::MAX,
                }),
            )
            .serve_with_incoming(u_incoming)
            .await;
    });
    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims/{name}",
            get(
                |axum::extract::Path(name): axum::extract::Path<String>| async move {
                    Json(serde_json::json!({
                        "metadata": { "name": name },
                        "status": {
                            "sandbox": { "name": "sb-unready", "podIPs": ["127.0.0.1"] },
                            "conditions": [{ "type": "Ready", "status": "True" }]
                        }
                    }))
                },
            )
            .delete(|| async { StatusCode::OK }),
        )
        .route(
            "/api/v1/namespaces/sumex-system/pods/sb-unready",
            get(|| async {
                Json(serde_json::json!({
                    "status": { "podIP": "127.0.0.1" }
                }))
            }),
        );
    let k_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k_addr = k_listener.local_addr().unwrap();
    let k_srv = tokio::spawn(async move {
        let _ = axum::serve(k_listener, k8s_app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k_addr}"),
            namespace: "sumex-system".into(),
            warm_pool: "warm-pool".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: u_port,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(2),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap()
    .with_probe_retry_delay(Duration::from_millis(10));

    // Failed readiness ping increments circuit breaker failure count instead of resetting it.
    let err = match runner.acquire_new_active_claim(true).await {
        Ok(_) => panic!("expected readiness ping failure"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("failed readiness ping"),
        "got: {err}"
    );
    let (_, failures) = runner.circuit_breaker.snapshot(Instant::now());
    assert_eq!(failures, 1);

    // probe_existing_claim_ping retries once when in_flight_steps > 1 (surviving transient unready ping).
    let mut g = SandboxClaimGuard::new(
        runner.client.clone(),
        runner.claim_item_url("sumex-claim-busy"),
        runner.tokens.clone(),
        "sumex-claim-busy".into(),
    );
    g.disarm();
    let busy_claim = ActiveRunClaim {
        claim_name: "sumex-claim-busy".into(),
        sandbox_name: "sb-busy".into(),
        client: pb::worker_node_service_client::WorkerNodeServiceClient::new(w_ch),
        dispatch_slots: Some(dispatch_slots_for_worker(2)),
        in_flight_steps: Arc::new(AtomicUsize::new(2)),
        draining_for_yield: AtomicBool::new(false),
        evict_when_idle: AtomicBool::new(false),
        in_flight_guard: std::sync::Mutex::new(Some(ClaimsInFlightGuard::enter(Arc::new(
            AtomicU64::new(0),
        )))),
        guard: std::sync::Mutex::new(Some(g)),
    };
    assert!(runner.probe_existing_claim_ping(&busy_claim).await);

    runner.drain_claim_cleanups(Duration::from_secs(1)).await;
    w_srv.abort();
    u_srv.abort();
    k_srv.abort();
}

#[tokio::test]
async fn issue_406_pool_b_unschedulable_and_missing_runtime_class_fast_fail() {
    let claim_doc = Arc::new(std::sync::Mutex::new(json!({
        "status": {
            "conditions": [{
                "type": "Ready",
                "status": "False",
                "reason": "Unschedulable",
                "message": "0/3 nodes are available: insufficient memory"
            }]
        }
    })));
    let pod_doc = Arc::new(std::sync::Mutex::new(json!({
        "status": {
            "conditions": [{
                "type": "PodScheduled",
                "status": "False",
                "reason": "InvalidRuntimeClass",
                "message": "RuntimeClass kata-missing not found"
            }]
        }
    })));
    let cd = Arc::clone(&claim_doc);
    let pd = Arc::clone(&pod_doc);
    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            axum::routing::get(move || {
                let d = cd.lock().unwrap().clone();
                async move { Json(d) }
            }),
        )
        .route(
            "/api/v1/namespaces/ns/pods/{name}",
            axum::routing::get(move || {
                let d = pd.lock().unwrap().clone();
                async move { Json(d) }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, k8s_app).await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let cas = CasStore::open(tmp.path()).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url,
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(30),
            worker_auth_token: None,
        },
        reg,
    )
    .unwrap();

    // 1. Direct SandboxClaim Unschedulable fast-fails far below 30s claim_timeout.
    let t0 = Instant::now();
    let err1 = runner.wait_for_claim_pod_ip("c-unsched").await.unwrap_err();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "took {:?}",
        t0.elapsed()
    );
    assert!(err1.to_string().contains("failed scheduling"), "got {err1}");
    assert!(err1.to_string().contains("Unschedulable"));

    // 2. Claim with plain Ready: False pointing at Pod with InvalidRuntimeClass fast-fails.
    *claim_doc.lock().unwrap() = json!({
        "status": {
            "conditions": [{ "type": "Ready", "status": "False" }],
            "sandbox": { "name": "sb-bad-rc" }
        }
    });
    let t1 = Instant::now();
    let err2 = runner.wait_for_claim_pod_ip("c-bad-rc").await.unwrap_err();
    assert!(
        t1.elapsed() < Duration::from_secs(2),
        "took {:?}",
        t1.elapsed()
    );
    assert!(err2.to_string().contains("failed scheduling"), "got {err2}");
    assert!(err2.to_string().contains("InvalidRuntimeClass"));

    // 3. Generic Ready: False without terminal reason remains reconciled (not fast-failed).
    let generic = json!({ "status": { "conditions": [{ "type": "Ready", "status": "False" }] } });
    assert!(is_claim_status_reconciled(&generic));
    assert!(detect_terminal_claim_failure(&generic).is_none());

    srv.abort();
}

#[tokio::test]
async fn issue_420_pool_b_oom_killed_inspection_covers_state_last_state_init_and_degrades_gracefully()
 {
    // 1. Pure detection matrix across state, lastState, initContainerStatuses, Pod phase, and non-OOM.
    let state_oom = json!({
        "spec": { "containers": [{ "name": "sumex-worker", "resources": { "limits": { "memory": "8Gi" } } }] },
        "status": {
            "containerStatuses": [{
                "name": "sumex-worker",
                "state": { "terminated": { "reason": "OOMKilled", "exitCode": 137 } }
            }]
        }
    });
    assert_eq!(
        detect_pod_oom_killed(&state_oom),
        Some(PodOomDiagnostic {
            container: "sumex-worker".into(),
            reason: "OOMKilled".into(),
            exit_code: Some(137),
            memory_limit: Some("8Gi".into()),
            from_last_state: false,
        })
    );

    let last_state_137 = json!({
        "spec": { "containers": [{ "name": "sumex-worker", "resources": { "limits": { "memory": "12Gi" } } }] },
        "status": {
            "containerStatuses": [{
                "name": "sumex-worker",
                "lastState": { "terminated": { "exitCode": 137 } }
            }]
        }
    });
    assert_eq!(
        detect_pod_oom_killed(&last_state_137),
        Some(PodOomDiagnostic {
            container: "sumex-worker".into(),
            reason: "OOMKilled".into(),
            exit_code: Some(137),
            memory_limit: Some("12Gi".into()),
            from_last_state: true,
        })
    );

    let init_oom = json!({
        "spec": { "initContainers": [{ "name": "seed-init", "resources": { "limits": { "memory": "256Mi" } } }] },
        "status": {
            "initContainerStatuses": [{
                "name": "seed-init",
                "state": { "terminated": { "reason": "OOMKilled", "exitCode": 137 } }
            }]
        }
    });
    assert_eq!(
        detect_pod_oom_killed(&init_oom),
        Some(PodOomDiagnostic {
            container: "seed-init".into(),
            reason: "OOMKilled".into(),
            exit_code: Some(137),
            memory_limit: Some("256Mi".into()),
            from_last_state: false,
        })
    );

    let pod_failed_oom = json!({
        "spec": { "containers": [{ "name": "sumex-worker", "resources": { "limits": { "memory": "4Gi" } } }] },
        "status": { "phase": "Failed", "reason": "OOMKilled", "message": "cgroup out of memory" }
    });
    assert_eq!(
        detect_pod_oom_killed(&pod_failed_oom).map(|d| (d.container, d.memory_limit)),
        Some(("pod".into(), Some("4Gi".into())))
    );

    let non_oom = json!({
        "status": {
            "containerStatuses": [{
                "name": "sumex-worker",
                "state": { "terminated": { "reason": "Error", "exitCode": 1 } }
            }]
        }
    });
    assert!(detect_pod_oom_killed(&non_oom).is_none());
    assert!(is_fatal_pod_loss_status(&Status::unknown("http2 error")));
    assert!(is_fatal_pod_loss_status(&Status::unknown(
        "error reading a body from connection"
    )));

    // 2. End-to-end Pool B transport error probes Pod BEFORE deleting SandboxClaim.
    struct Http2ErrWorker;
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for Http2ErrWorker {
        async fn ping(
            &self,
            _: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "sumex-kata-pool-oom".into(),
                backend: "local".into(),
                kernel_release: "6.1".into(),
                ready: true,
                max_slots: 1,
            }))
        }
        async fn execute_remote_step(
            &self,
            _: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            Err(Status::unknown("http2 error"))
        }
    }

    let events = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let pod_resp = Arc::new(std::sync::Mutex::new((
        axum::http::StatusCode::OK,
        state_oom.clone(),
    )));
    let ev_pod = Arc::clone(&events);
    let pr = Arc::clone(&pod_resp);
    let ev_del = Arc::clone(&events);
    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            axum::routing::post(|| async { Json(json!({ "metadata": { "name": "c-oom" } })) }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            axum::routing::get(|| async {
                Json(json!({
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": "sumex-kata-pool-oom", "podIPs": ["127.0.0.1"] }
                    }
                }))
            })
            .delete(move || {
                let ev = Arc::clone(&ev_del);
                async move {
                    ev.lock().unwrap().push("delete_claim".into());
                    Json(json!({ "status": "Success" }))
                }
            }),
        )
        .route(
            "/api/v1/namespaces/ns/pods/{name}",
            axum::routing::get(move || {
                let ev = Arc::clone(&ev_pod);
                let p = Arc::clone(&pr);
                async move {
                    ev.lock().unwrap().push("get_pod".into());
                    let (code, body) = p.lock().unwrap().clone();
                    (code, Json(body))
                }
            }),
        );
    let k8s_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_url = format!("http://{}", k8s_l.local_addr().unwrap());
    let k8s_srv = tokio::spawn(async move {
        let _ = axum::serve(k8s_l, k8s_app).await;
    });

    let w_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_port = w_l.local_addr().unwrap().port();
    let w_srv = tokio::spawn(async move {
        let inc = tokio_stream::wrappers::TcpListenerStream::new(w_l);
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(Http2ErrWorker),
            )
            .serve_with_incoming(inc)
            .await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let cas = CasStore::open(tmp.path()).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: k8s_url,
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: w_port,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        reg,
    )
    .unwrap();
    let ws = tempfile::tempdir().unwrap();
    let mut step = crate::cluster::tests::mk_test_step("build-oom", vec!["true"]);
    step.cache_policy = sumex_core::CachePolicy::Disabled;
    step.resources.timeout_ms = 5_000;

    let err1 = runner.execute_step(ws.path(), &step).await.unwrap_err();
    let msg1 = err1.to_string();
    assert!(msg1.contains("Pool B Kata worker OOMKilled"), "got {msg1}");
    assert!(msg1.contains("sumex-kata-pool-oom"), "got {msg1}");
    assert!(msg1.contains("8Gi"), "got {msg1}");
    assert_eq!(
        *events.lock().unwrap(),
        vec!["get_pod".to_string(), "delete_claim".to_string()]
    );

    // 3. Pod lookup error (500) degrades gracefully to original transport error and still cleans up.
    events.lock().unwrap().clear();
    *pod_resp.lock().unwrap() = (
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        json!({ "message": "apiserver hiccup" }),
    );
    let err2 = runner.execute_step(ws.path(), &step).await.unwrap_err();
    let msg2 = err2.to_string();
    assert!(msg2.contains("http2 error"), "got {msg2}");
    assert!(!msg2.contains("OOMKilled"), "got {msg2}");
    assert_eq!(
        *events.lock().unwrap(),
        vec!["get_pod".to_string(), "delete_claim".to_string()]
    );

    k8s_srv.abort();
    w_srv.abort();
}
