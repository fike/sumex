// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn issue_245_run_scoped_pool_b_lease_reuse_strict_isolation_deadlock_and_recovery() {
    use axum::Router;
    use axum::extract::Path as AxumPath;
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Clone)]
    struct MockK8sState {
        worker_ip: String,
        creates: Arc<AtomicUsize>,
        deletes: Arc<AtomicUsize>,
        claims: Arc<tokio::sync::Mutex<HashMap<String, String>>>,
    }

    async fn create_claim(
        axum::extract::State(st): axum::extract::State<MockK8sState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> (StatusCode, axum::Json<serde_json::Value>) {
        let name = body
            .pointer("/metadata/name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let idx = st.creates.fetch_add(1, Ordering::SeqCst) + 1;
        let sb_name = format!("kata-sb-{idx}");
        st.claims.lock().await.insert(name.clone(), sb_name.clone());
        (
            StatusCode::CREATED,
            axum::Json(serde_json::json!({
                "metadata": { "name": name },
                "status": {
                    "conditions": [{ "type": "Ready", "status": "True" }],
                    "sandbox": { "name": sb_name, "podIPs": [st.worker_ip] }
                }
            })),
        )
    }

    async fn get_claim(
        axum::extract::State(st): axum::extract::State<MockK8sState>,
        AxumPath(name): AxumPath<String>,
    ) -> (StatusCode, axum::Json<serde_json::Value>) {
        if let Some(sb_name) = st.claims.lock().await.get(&name).cloned() {
            (
                StatusCode::OK,
                axum::Json(serde_json::json!({
                    "metadata": { "name": name },
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": sb_name, "podIPs": [st.worker_ip] }
                    }
                })),
            )
        } else {
            (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({})))
        }
    }

    async fn delete_claim(
        axum::extract::State(st): axum::extract::State<MockK8sState>,
        AxumPath(name): AxumPath<String>,
    ) -> StatusCode {
        st.deletes.fetch_add(1, Ordering::SeqCst);
        st.claims.lock().await.remove(&name);
        StatusCode::OK
    }

    struct ToggleWorker {
        ping_ready: Arc<AtomicBool>,
        ping_fail_once: Arc<AtomicBool>,
        fail_exec: Arc<AtomicBool>,
        seen_run_ids: Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for ToggleWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<tonic::Response<pb::WorkerPingResponse>, tonic::Status> {
            Ok(tonic::Response::new(pb::WorkerPingResponse {
                worker_id: "kata-mock".into(),
                backend: "local_isolated".into(),
                kernel_release: "6.12-kata".into(),
                ready: self.ping_ready.load(Ordering::SeqCst)
                    && !self.ping_fail_once.swap(false, Ordering::SeqCst),
                max_slots: 0,
            }))
        }
        async fn execute_remote_step(
            &self,
            req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<tonic::Response<pb::ExecuteRemoteStepResponse>, tonic::Status> {
            self.seen_run_ids
                .lock()
                .unwrap()
                .push(req.into_inner().run_id);
            if self.fail_exec.swap(false, Ordering::SeqCst) {
                return Err(tonic::Status::unavailable("simulated pod crash"));
            }
            Ok(tonic::Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 5,
                vm_boot_ms: 0,
                runner_backend: "remote:local_isolated".into(),
                worker_id: "kata-mock".into(),
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_files: vec![],
                output_blobs: vec![],
                compile_cache_seed_outcome: "hit_overlay".into(),
                compile_cache_seed_ms: 17,
                compiler_cache_hits: 0,
                compiler_cache_misses: 0,
                seed_hydration_outcome: String::new(),
                seed_hydration_ms: 0,
                mutant_cache_updates: Vec::new(),
            }))
        }
    }

    let ping_ready = Arc::new(AtomicBool::new(true));
    let fail_exec = Arc::new(AtomicBool::new(false));
    let seen_run_ids = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_run_ids_srv = seen_run_ids.clone();
    let worker_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker_port = worker_listener.local_addr().unwrap().port();
    let worker_srv = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(ToggleWorker {
                    ping_ready,
                    ping_fail_once: Arc::new(AtomicBool::new(false)),
                    fail_exec,
                    seen_run_ids: seen_run_ids_srv,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(
                worker_listener,
            ))
            .await
            .unwrap();
    });
    let worker_ip = "127.0.0.1".to_string();
    let k8s_state = MockK8sState {
        worker_ip: worker_ip.clone(),
        creates: Arc::new(AtomicUsize::new(0)),
        deletes: Arc::new(AtomicUsize::new(0)),
        claims: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
    };
    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            post(create_claim),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            get(get_claim).delete(delete_claim),
        )
        .with_state(k8s_state.clone());
    let k8s_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_url = format!("http://{}", k8s_listener.local_addr().unwrap());
    let k8s_srv = tokio::spawn(async move {
        axum::serve(k8s_listener, app).await.unwrap();
    });

    let cas_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(cas_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let metrics = Arc::new(crate::metrics::MetricsRegistry::new());
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: k8s_url.clone(),
            namespace: "ns".into(),
            warm_pool: "kata-pool".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port,
            control_plane_advertise_url: "http://127.0.0.1:1".into(),
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        registry.clone(),
    )
    .unwrap()
    .with_max_concurrent_claims(1)
    .with_claim_queue_timeout(Duration::from_secs(5))
    .with_run_scoped_leases(true);
    runner.attach_metrics(metrics.clone());

    let ws = tempfile::tempdir().unwrap();
    let mk_step = |id: &str, stage: sumex_core::Stage, iso: sumex_core::IsolationTier| StepSpec {
        id: id.into(),
        name: None,
        stage,
        command: vec!["true".into()],
        commands: vec![],
        workdir: ".".into(),
        depends_on: vec![],
        inputs: vec![],
        interface_inputs: vec![],
        outputs: vec![],
        env_allowlist: vec![],
        env: Default::default(),
        cache_policy: sumex_core::CachePolicy::Disabled,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        flakiness: sumex_core::FlakinessConfig::default(),
        resources: sumex_core::ResourceLimits::default(),
        distiller: sumex_core::DistillerKind::Auto,
        isolation: iso,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    let ctx_r1 = StepDispatchContext {
        run_id: Some("run_lease_1".into()),
        repo_id: "fike/ibitus-os".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };

    // 1. Two Auto/PrePr steps in the same run reuse 1 SandboxClaim.
    assert!(!runner.has_run_lease("run_lease_1").await);
    let out1 = runner
        .execute_step_with_context(
            ws.path(),
            &mk_step(
                "s1",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r1,
        )
        .await
        .unwrap();
    assert!(runner.has_run_lease("run_lease_1").await);
    assert!(!runner.has_run_lease("other_run").await);
    assert_eq!(
        seen_run_ids.lock().unwrap().last().map(String::as_str),
        Some("run_lease_1")
    );
    assert_eq!(
        out1.compile_cache_seed_outcome.as_deref(),
        Some("hit_overlay")
    );
    assert_eq!(out1.compile_cache_seed_ms, 17);
    let prom_after_s1 = metrics.render_prometheus(&sumex_core::FinOpsSummary::default());
    assert!(
        prom_after_s1.contains(r#"sumex_pool_b_compile_cache_seed_total{outcome="hit_overlay"} 1"#)
    );
    assert!(prom_after_s1.contains("sumex_pool_b_compile_cache_seed_ms_sum 17"));
    let out2 = tokio::time::timeout(
        Duration::from_secs(10),
        runner.execute_step_with_context(
            ws.path(),
            &mk_step(
                "s2",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r1,
        ),
    )
    .await
    .expect("reused lease step s2 must finish within 10s")
    .unwrap();
    assert_eq!(out1.exit_code, 0);
    assert_eq!(out2.exit_code, 0);
    assert_eq!(out2.vm_boot_ms, 0);
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 1);
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 0);
    let prom = metrics.render_prometheus(&sumex_core::FinOpsSummary::default());
    assert!(prom.contains("sumex_pool_b_lease_reuses_total 1"));

    // 2. Mixed strict EphemeralVm step in same run with max_concurrent_claims=1 avoids deadlock.
    let out3 = tokio::time::timeout(
        Duration::from_secs(2),
        runner.execute_step_with_context(
            ws.path(),
            &mk_step(
                "s3-strict",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::EphemeralVm,
            ),
            &ctx_r1,
        ),
    )
    .await
    .expect("strict EphemeralVm step must not deadlock")
    .unwrap();
    assert_eq!(out3.exit_code, 0);
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 2);
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 2);

    // 3. Stage::Release always uses dedicated 1-VM-per-step claim.
    let out4 = tokio::time::timeout(
        Duration::from_secs(2),
        runner.execute_step_with_context(
            ws.path(),
            &mk_step(
                "s4-rel",
                sumex_core::Stage::Release,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r1,
        ),
    )
    .await
    .expect("Stage::Release step must not deadlock")
    .unwrap();
    assert_eq!(out4.exit_code, 0);
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 3);
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 3);

    // Blank/whitespace run_id falls back to ws_ token on ExecuteRemoteStepRequest.
    let ctx_blank = StepDispatchContext {
        run_id: Some("   ".into()),
        repo_id: "fike/ibitus-os".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    runner
        .execute_step_with_context(
            ws.path(),
            &mk_step(
                "s4-blank",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::EphemeralVm,
            ),
            &ctx_blank,
        )
        .await
        .unwrap();
    assert!(
        seen_run_ids
            .lock()
            .unwrap()
            .last()
            .is_some_and(|id| id.starts_with("ws_"))
    );
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 4);
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 4);

    // 4. Mid-run unhealthy pod triggers cleanup + replacement claim.
    let ctx_r2 = StepDispatchContext {
        run_id: Some("run_lease_2".into()),
        repo_id: "fike/ibitus-os".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    runner
        .execute_step_with_context(
            ws.path(),
            &mk_step(
                "r2-s1",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r2,
        )
        .await
        .unwrap();
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 5);
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 4);
    runner.release_run_lease("run_lease_2").await;
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 5);

    // 5. with_run_scoped_leases(false) restores 1-VM-per-step for Auto steps.
    let disabled = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: k8s_url.clone(),
            namespace: "ns".into(),
            warm_pool: "kata-pool".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port,
            control_plane_advertise_url: "http://127.0.0.1:1".into(),
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        registry.clone(),
    )
    .unwrap()
    .with_run_scoped_leases(false);
    assert!(!step_allows_run_scoped_lease(
        &mk_step(
            "d1",
            sumex_core::Stage::PrePr,
            sumex_core::IsolationTier::Auto
        ),
        &ctx_r2,
        false
    ));
    disabled
        .execute_step_with_context(
            ws.path(),
            &mk_step(
                "d1",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r2,
        )
        .await
        .unwrap();
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 6);
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 6);

    // 6. Mid-run ping ready=false replaces dead claim cleanly.
    let ping_ready2 = Arc::new(AtomicBool::new(true));
    let ping_fail_once2 = Arc::new(AtomicBool::new(false));
    let fail_exec2 = Arc::new(AtomicBool::new(false));
    let w2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w2_port = w2_listener.local_addr().unwrap().port();
    let pr2 = ping_ready2.clone();
    let pfo2 = ping_fail_once2.clone();
    let fe2 = fail_exec2.clone();
    let w2_srv = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(ToggleWorker {
                    ping_ready: pr2,
                    ping_fail_once: pfo2,
                    fail_exec: fe2,
                    seen_run_ids: Arc::new(std::sync::Mutex::new(Vec::new())),
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w2_listener))
            .await
            .unwrap();
    });
    let runner2 = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: k8s_url,
                namespace: "ns".into(),
                warm_pool: "kata-pool".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: w2_port,
                control_plane_advertise_url: "http://127.0.0.1:1".into(),
                claim_timeout: Duration::from_secs(5),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_max_concurrent_claims(1)
        .with_claim_queue_timeout(Duration::from_secs(5)),
    );
    let ctx_r3 = StepDispatchContext {
        run_id: Some("run_recover".into()),
        repo_id: "fike/ibitus-os".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    runner2
        .execute_step_with_context(
            ws.path(),
            &mk_step(
                "rec-1",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r3,
        )
        .await
        .unwrap();
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 7);
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 6);
    // Simulate unhealthy pod -> next step replaces claim with a healthy replacement.
    ping_fail_once2.store(true, Ordering::SeqCst);
    runner2
        .execute_step_with_context(
            ws.path(),
            &mk_step(
                "rec-2",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r3,
        )
        .await
        .unwrap();
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 8);
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 7);
    // Simulate permanently unready replacement pod -> fails closed and deletes claim.
    ping_ready2.store(false, Ordering::SeqCst);
    let unready_err = runner2
        .execute_step_with_context(
            ws.path(),
            &mk_step(
                "rec-2-unready",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r3,
        )
        .await
        .unwrap_err();
    assert!(
        unready_err.to_string().contains("failed readiness ping"),
        "unexpected unready error: {unready_err}"
    );
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 9);
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 9);
    // Re-seed healthy claim and simulate RPC failure -> tears down active claim immediately.
    ping_ready2.store(true, Ordering::SeqCst);
    runner2
        .execute_step_with_context(
            ws.path(),
            &mk_step(
                "rec-3-seed",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r3,
        )
        .await
        .unwrap();
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 10);
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 9);
    fail_exec2.store(true, Ordering::SeqCst);
    let err = runner2
        .execute_step_with_context(
            ws.path(),
            &mk_step(
                "rec-3",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r3,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("simulated pod crash"));
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 10);
    // Drop-spawned lease release must execute asynchronously BEFORE drain_claim_cleanups.
    runner2
        .execute_step_with_context(
            ws.path(),
            &mk_step(
                "rec-4",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto,
            ),
            &ctx_r3,
        )
        .await
        .unwrap();
    assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 11);
    runner2.spawn_release_run_lease("run_recover".into());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if k8s_state.deletes.load(Ordering::SeqCst) == 11
            && !runner2.has_run_lease("run_recover").await
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "spawn_release_run_lease did not release claim asynchronously"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Finished handles are pruned synchronously on registration.
    let wait_all_finished = |r: Arc<K8sSandboxPoolRunner>| async move {
        let dl = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let all_done = {
                let guard = r
                    .cleanup_tasks_handle()
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                guard.iter().all(|h| h.is_finished())
            };
            if all_done {
                break;
            }
            assert!(
                tokio::time::Instant::now() < dl,
                "cleanup handle did not finish"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    wait_all_finished(runner2.clone()).await;
    runner2.spawn_release_run_lease("noop_fast".into());
    assert_eq!(
        runner2.pending_cleanup_task_count().await,
        1,
        "synchronous registration must prune finished cleanup handles"
    );
    wait_all_finished(runner2.clone()).await;
    let prev_id = {
        let guard = runner2
            .cleanup_tasks_handle()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard[0].id()
    };
    runner2.spawn_release_run_lease("noop_sync".into());
    {
        let guard = runner2
            .cleanup_tasks_handle()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        assert_eq!(
            guard.len(),
            1,
            "consecutive synchronous registration must prune finished handles"
        );
        assert!(
            guard.iter().any(|h| h.id() != prev_id),
            "synchronous registration must immediately contain the new task handle"
        );
    }
    assert_eq!(
        runner2.drain_claim_cleanups(Duration::from_secs(5)).await,
        1
    );
    assert_eq!(
        runner2.drain_claim_cleanups(Duration::from_secs(5)).await,
        0
    );
    assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 11);

    w2_srv.abort();
    worker_srv.abort();
    k8s_srv.abort();
}

#[tokio::test]
async fn wave_b3_pool_b_concurrent_lease_mixed_eviction_queue_timeout_reaper_and_breaker() {
    use axum::extract::{Path as AxumPath, Query, State};
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Half-open probe guard prevents stampede and clears on drop/success/failure.
    let cb = Arc::new(super::k8s_sandbox::PoolBCircuitBreaker::new(
        1,
        Duration::from_millis(50),
        Duration::from_millis(200),
    ));
    let t0 = std::time::Instant::now();
    assert!(cb.try_acquire_circuit_slot(t0).unwrap().is_none());
    assert!(cb.record_failure(t0));
    assert!(cb.try_acquire_circuit_slot(t0).is_err());
    let probe = cb
        .try_acquire_circuit_slot(t0 + Duration::from_millis(50))
        .unwrap()
        .expect("first caller at exact backoff boundary gets half-open probe");
    assert!(
        cb.check_open(t0 + Duration::from_millis(60)).is_err(),
        "check_open must block while probe is in flight"
    );
    assert!(
        cb.try_acquire_circuit_slot(t0 + Duration::from_millis(60))
            .is_err(),
        "concurrent caller must be rejected while probe is in flight"
    );
    drop(probe);
    assert!(cb.check_open(t0 + Duration::from_millis(60)).is_ok());
    let _probe2 = cb
        .try_acquire_circuit_slot(t0 + Duration::from_millis(60))
        .unwrap()
        .expect("dropping probe frees half-open slot");
    cb.record_success();
    assert!(
        cb.try_acquire_circuit_slot(t0 + Duration::from_millis(60))
            .unwrap()
            .is_none()
    );

    // 2. Concurrent Auto steps share 1 claim without serializing, and mixed strict step
    //    does not poison the run lease.
    struct BarrierWorker {
        barrier: Arc<tokio::sync::Barrier>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for BarrierWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<tonic::Response<pb::WorkerPingResponse>, tonic::Status> {
            Ok(tonic::Response::new(pb::WorkerPingResponse {
                worker_id: "b-worker".into(),
                backend: "local_isolated".into(),
                kernel_release: "6.12".into(),
                ready: true,
                max_slots: 2,
            }))
        }
        async fn execute_remote_step(
            &self,
            req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<tonic::Response<pb::ExecuteRemoteStepResponse>, tonic::Status> {
            let spec: StepSpec = serde_json::from_str(&req.into_inner().step_spec_json).unwrap();
            if spec.id.starts_with("par-") {
                self.barrier.wait().await;
            }
            Ok(tonic::Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "remote:local_isolated".into(),
                worker_id: "b-worker".into(),
                ..Default::default()
            }))
        }
    }
    let w_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_port = w_listener.local_addr().unwrap().port();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let w_srv = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(BarrierWorker {
                    barrier,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_listener))
            .await
            .unwrap();
    });

    #[derive(Clone, Default)]
    struct B3MockK8s {
        worker_port_ready: Arc<AtomicUsize>,
        creates: Arc<AtomicUsize>,
        delete_attempts: Arc<AtomicUsize>,
        reaped_names: Arc<tokio::sync::Mutex<Vec<String>>>,
    }
    let st = B3MockK8s::default();
    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            post(|State(s): State<B3MockK8s>| async move {
                s.creates.fetch_add(1, Ordering::SeqCst);
                (StatusCode::CREATED, Json(json!({})))
            })
            .get(|Query(q): Query<HashMap<String, String>>| async move {
                if q.get("continue").map(String::as_str) == Some("tok-p2") {
                    Json(json!({
                        "items": [{
                            "metadata": {
                                "name": "sumex-claim-p2",
                                "annotations": {
                                    "sumex.dev/created-at-unix-secs": "10000",
                                    "sumex.dev/ttl-secs": "5"
                                }
                            }
                        }]
                    }))
                } else {
                    let future_created = (sumex_core::cas::unix_now_ms() / 1000) + 3600;
                    Json(json!({
                        "metadata": { "continue": "tok-p2" },
                        "items": [
                            {
                                "metadata": {
                                    "name": "sumex-claim-p1",
                                    "annotations": {
                                        "sumex.dev/created-at-unix-secs": "10000",
                                        "sumex.dev/ttl-secs": "5"
                                    }
                                }
                            },
                            {
                                "metadata": {
                                    "name": "sumex-claim-future",
                                    "annotations": {
                                        "sumex.dev/created-at-unix-secs": future_created.to_string(),
                                        "sumex.dev/ttl-secs": "60"
                                    }
                                }
                            }
                        ]
                    }))
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            get(
                |State(s): State<B3MockK8s>, AxumPath(name): AxumPath<String>| async move {
                    let _ = s.worker_port_ready.load(Ordering::SeqCst);
                    Json(json!({
                        "metadata": { "name": name },
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "True" }],
                            "sandbox": { "name": "sb-b3", "podIPs": ["127.0.0.1"] }
                        }
                    }))
                },
            )
            .delete(
                |State(s): State<B3MockK8s>, AxumPath(name): AxumPath<String>| async move {
                    if name == "sumex-claim-badreq" {
                        s.delete_attempts.fetch_add(1, Ordering::SeqCst);
                        return (StatusCode::BAD_REQUEST, HeaderMap::new(), Json(json!({})));
                    }
                    if name == "sumex-claim-503" {
                        s.delete_attempts.fetch_add(1, Ordering::SeqCst);
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            HeaderMap::new(),
                            Json(json!({})),
                        );
                    }
                    if name == "sumex-claim-retry" {
                        let attempt = s.delete_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                        if attempt == 1 {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                HeaderMap::new(),
                                Json(json!({})),
                            );
                        }
                        if attempt == 2 {
                            let mut h = HeaderMap::new();
                            h.insert(header::RETRY_AFTER, "0".parse().unwrap());
                            return (StatusCode::TOO_MANY_REQUESTS, h, Json(json!({})));
                        }
                        return (StatusCode::OK, HeaderMap::new(), Json(json!({})));
                    }
                    s.reaped_names.lock().await.push(name);
                    (StatusCode::OK, HeaderMap::new(), Json(json!({})))
                },
            ),
        )
        .with_state(st.clone());
    let k8s_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_url = format!("http://{}", k8s_listener.local_addr().unwrap());
    let k8s_srv = tokio::spawn(async move { axum::serve(k8s_listener, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let runner = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: k8s_url.clone(),
                namespace: "ns".into(),
                warm_pool: "wp".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: w_port,
                control_plane_advertise_url: "http://127.0.0.1:1".into(),
                claim_timeout: Duration::from_secs(3),
                worker_auth_token: None,
            },
            registry.clone(),
        )
        .unwrap()
        .with_max_concurrent_claims(1)
        .with_claim_queue_timeout(Duration::from_millis(80)),
    );
    let mk = |id: &str, iso: sumex_core::IsolationTier| {
        let mut s = mk_step(id, vec!["true"]);
        s.isolation = iso;
        s
    };
    let ctx = StepDispatchContext {
        run_id: Some("run_b3".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let r_a = runner.clone();
    let r_b = runner.clone();
    let d_a = dir.path().to_path_buf();
    let d_b = dir.path().to_path_buf();
    let c_a = ctx.clone();
    let c_b = ctx.clone();
    let s_par1 = mk("par-1", sumex_core::IsolationTier::Auto);
    let s_par2 = mk("par-2", sumex_core::IsolationTier::Auto);
    // Two parallel steps hit a 2-party barrier inside execute_remote_step — impossible if serialized!
    tokio::time::timeout(Duration::from_secs(3), async {
        let (ra, rb) = tokio::join!(
            r_a.execute_step_with_context(&d_a, &s_par1, &c_a),
            r_b.execute_step_with_context(&d_b, &s_par2, &c_b),
        );
        ra.unwrap();
        rb.unwrap();
    })
    .await
    .expect("parallel run-scoped steps must not serialize behind lease.state");
    assert_eq!(st.creates.load(Ordering::SeqCst), 1);

    // Mixed strict EphemeralVm evicts idle claim without marking released = true.
    runner
        .execute_step_with_context(
            dir.path(),
            &mk("strict-mid", sumex_core::IsolationTier::EphemeralVm),
            &ctx,
        )
        .await
        .unwrap();
    runner
        .execute_step_with_context(
            dir.path(),
            &mk("auto-after", sumex_core::IsolationTier::Auto),
            &ctx,
        )
        .await
        .unwrap();

    // Queue timeout triggers cleanly when permit is held.
    runner.release_run_lease("run_b3").await;
    let held = tokio::time::timeout(
        Duration::from_secs(2),
        runner.claim_semaphore.clone().acquire_owned(),
    )
    .await
    .expect("release_run_lease must free permit")
    .unwrap();
    let q_err = runner.acquire_claim_permit().await.unwrap_err().to_string();
    assert!(q_err.contains("concurrency slot"), "got: {q_err}");
    drop(held);

    // 3. Delete retry recovers from 503 + 429 Retry-After: 0 -> 200.
    assert!(super::k8s_sandbox::is_retryable_k8s_delete_status(
        StatusCode::REQUEST_TIMEOUT
    ));
    assert!(super::k8s_sandbox::is_retryable_k8s_delete_status(
        StatusCode::TOO_MANY_REQUESTS
    ));
    assert!(super::k8s_sandbox::is_retryable_k8s_delete_status(
        StatusCode::SERVICE_UNAVAILABLE
    ));
    assert!(!super::k8s_sandbox::is_retryable_k8s_delete_status(
        StatusCode::BAD_REQUEST
    ));
    runner
        .delete_claim_checked("sumex-claim-retry")
        .await
        .unwrap();
    assert_eq!(st.delete_attempts.load(Ordering::SeqCst), 3);

    st.delete_attempts.store(0, Ordering::SeqCst);
    let bad_err = runner
        .delete_claim_checked("sumex-claim-badreq")
        .await
        .unwrap_err();
    assert!(bad_err.to_string().contains("400"));
    assert_eq!(st.delete_attempts.load(Ordering::SeqCst), 1);

    st.delete_attempts.store(0, Ordering::SeqCst);
    let retry_err = runner
        .delete_claim_checked("sumex-claim-503")
        .await
        .unwrap_err();
    assert!(retry_err.to_string().contains("503"));
    assert_eq!(st.delete_attempts.load(Ordering::SeqCst), 3);

    // Transport error retry in delete_claim_request makes exactly 3 attempts before failing.
    let drop_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let drop_addr = drop_listener.local_addr().unwrap();
    let drop_accepts = Arc::new(AtomicUsize::new(0));
    let drop_accepts_c = drop_accepts.clone();
    let drop_srv = tokio::spawn(async move {
        while let Ok((sock, _)) = drop_listener.accept().await {
            drop_accepts_c.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        }
    });
    let drop_err = super::k8s_sandbox::delete_claim_request(
        &runner.client,
        &format!("http://{drop_addr}/sandboxclaims/sumex-claim-drop-conn"),
        &runner.tokens,
        "sumex-claim-drop-conn",
    )
    .await
    .unwrap_err();
    drop_srv.abort();
    assert!(drop_err.to_string().contains("sumex-claim-drop-conn"));
    assert_eq!(drop_accepts.load(Ordering::SeqCst), 3);

    // 4. Paginated reaper deletes expired claims across continuation pages, skipping active.
    let reaped = runner.reap_orphaned_claims(20_000).await.unwrap();
    assert_eq!(reaped, 2);
    let names = st.reaped_names.lock().await.clone();
    assert!(names.contains(&"sumex-claim-p1".to_string()));
    assert!(names.contains(&"sumex-claim-p2".to_string()));
    assert!(!names.contains(&"sumex-claim-future".to_string()));

    // Periodic reaper returns None for zero interval and sweeps once before shutdown.
    assert!(runner.spawn_periodic_reaper(Duration::ZERO, None).is_none());
    let (sh_tx, sh_rx) = tokio::sync::watch::channel(false);
    st.reaped_names.lock().await.clear();
    let reaper_h = runner
        .spawn_periodic_reaper(Duration::from_millis(25), Some(sh_rx))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(90)).await;
    let _ = sh_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), reaper_h)
        .await
        .unwrap()
        .unwrap();
    let periodic_names = st.reaped_names.lock().await.clone();
    assert!(
        periodic_names.len() >= 2,
        "periodic reaper must execute at least one sweep"
    );
    assert!(
        !periodic_names.contains(&"sumex-claim-future".to_string()),
        "periodic reaper must compute unix_now_ms() / 1000 and skip future claims"
    );

    // 5. Circuit breaker does NOT reset when pod gets IP but gRPC connect fails.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let breaker_runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: k8s_url,
            namespace: "ns".into(),
            warm_pool: "wp".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: dead_port,
            control_plane_advertise_url: "http://127.0.0.1:1".into(),
            claim_timeout: Duration::from_millis(120),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap()
    .with_circuit_breaker(2, Duration::from_secs(5), Duration::from_secs(10));
    let e1 = breaker_runner
        .execute_step(
            dir.path(),
            &mk("b1", sumex_core::IsolationTier::EphemeralVm),
        )
        .await
        .unwrap_err();
    assert!(e1.to_string().contains("connect ephemeral"));
    assert_eq!(breaker_runner.pool_b_snapshot().consecutive_failures, 1);
    assert!(!breaker_runner.pool_b_snapshot().circuit_breaker_open);
    let _e2 = breaker_runner
        .execute_step(
            dir.path(),
            &mk("b2", sumex_core::IsolationTier::EphemeralVm),
        )
        .await
        .unwrap_err();
    assert_eq!(breaker_runner.pool_b_snapshot().consecutive_failures, 2);
    assert!(breaker_runner.pool_b_snapshot().circuit_breaker_open);

    w_srv.abort();
    k8s_srv.abort();
}

#[tokio::test]
async fn issue_359_pool_b_deadlock_handoff_half_open_and_multislot_cleanup() {
    use axum::extract::Path as AxumPath;
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    #[derive(Clone)]
    struct K8s359State {
        creates: Arc<AtomicUsize>,
        deletes: Arc<AtomicUsize>,
        claims: Arc<tokio::sync::Mutex<HashMap<String, String>>>,
        create_entered: Option<Arc<Notify>>,
        create_gate: Option<Arc<Notify>>,
        fail_create: Arc<AtomicBool>,
    }
    async fn k8s_359_create(
        axum::extract::State(st): axum::extract::State<K8s359State>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        if st.fail_create.load(Ordering::Acquire) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "message": "injected failure" })),
            );
        }
        let name = body
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let idx = st.creates.fetch_add(1, Ordering::SeqCst);
        let sb = format!("kata-359-{}", idx + 1);
        st.claims.lock().await.insert(name.clone(), sb.clone());
        if idx == 0 {
            if let Some(ref entered) = st.create_entered {
                entered.notify_one();
            }
            if let Some(ref gate) = st.create_gate {
                gate.notified().await;
            }
        }
        (
            StatusCode::CREATED,
            Json(json!({
                "metadata": { "name": name },
                "status": {
                    "conditions": [{ "type": "Ready", "status": "True" }],
                    "sandbox": { "name": sb, "podIPs": ["127.0.0.1"] }
                }
            })),
        )
    }
    async fn k8s_359_get(
        axum::extract::State(st): axum::extract::State<K8s359State>,
        AxumPath(name): AxumPath<String>,
    ) -> (StatusCode, Json<Value>) {
        if let Some(sb) = st.claims.lock().await.get(&name).cloned() {
            (
                StatusCode::OK,
                Json(json!({
                    "metadata": { "name": name },
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": sb, "podIPs": ["127.0.0.1"] }
                    }
                })),
            )
        } else {
            (StatusCode::NOT_FOUND, Json(json!({})))
        }
    }
    async fn k8s_359_delete(
        axum::extract::State(st): axum::extract::State<K8s359State>,
        AxumPath(name): AxumPath<String>,
    ) -> StatusCode {
        st.deletes.fetch_add(1, Ordering::SeqCst);
        st.claims.lock().await.remove(&name);
        StatusCode::OK
    }
    let spawn_k8s_359 = |create_entered: Option<Arc<Notify>>, create_gate: Option<Arc<Notify>>| async move {
        let st = K8s359State {
            creates: Arc::new(AtomicUsize::new(0)),
            deletes: Arc::new(AtomicUsize::new(0)),
            claims: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            create_entered,
            create_gate,
            fail_create: Arc::new(AtomicBool::new(false)),
        };
        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(k8s_359_create),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(k8s_359_get).delete(k8s_359_delete),
            )
            .with_state(st.clone());
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });
        (st, format!("http://{addr}"), srv)
    };

    struct Worker359 {
        max_slots: u32,
        step_entered: HashMap<String, Arc<Notify>>,
        step_gate: HashMap<String, Arc<Notify>>,
        ping_entered: Option<Arc<Notify>>,
        ping_gate: Option<Arc<Notify>>,
        active_long_at_ping: Arc<AtomicUsize>,
        lease_probe: Arc<tokio::sync::Mutex<Option<Arc<RunSandboxLease>>>>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for Worker359 {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            if let Some(lease) = self.lease_probe.lock().await.clone() {
                let count = lease.state.lock().unwrap().active_long_step_deadlines.len();
                self.active_long_at_ping.store(count, Ordering::SeqCst);
            }
            if let Some(ref entered) = self.ping_entered {
                entered.notify_one();
            }
            if let Some(ref gate) = self.ping_gate {
                gate.notified().await;
            }
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "w-359".into(),
                backend: "local_isolated".into(),
                kernel_release: "6.12-kata".into(),
                ready: true,
                max_slots: self.max_slots,
            }))
        }
        async fn execute_remote_step(
            &self,
            req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            let spec: StepSpec = serde_json::from_str(&req.into_inner().step_spec_json).unwrap();
            if let Some(entered) = self.step_entered.get(&spec.id) {
                entered.notify_one();
            }
            if let Some(gate) = self.step_gate.get(&spec.id) {
                gate.notified().await;
            }
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_ms: 1,
                vm_boot_ms: 0,
                output_files: Vec::new(),
                output_blobs: Vec::new(),
                runner_backend: "local_isolated".into(),
                worker_id: "w-359".into(),
                l1_cache_hits: 0,
                blobs_fetched: 0,
                compile_cache_seed_outcome: String::new(),
                compile_cache_seed_ms: 0,
                compiler_cache_hits: 0,
                compiler_cache_misses: 0,
                seed_hydration_outcome: String::new(),
                seed_hydration_ms: 0,
                mutant_cache_updates: Vec::new(),
            }))
        }
    }
    let spawn_worker_359 = |svc: Worker359| async move {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(l);
        let srv = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(svc))
                .serve_with_incoming(incoming)
                .await;
        });
        (port, srv)
    };
    let mk_runner_359 = |api_url: String, port: u16, max_claims: usize| async move {
        let tmp = tempfile::tempdir().unwrap();
        let cas = sumex_core::CasStore::open(tmp.path()).await.unwrap();
        let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
        let r = Arc::new(
            K8sSandboxPoolRunner::new(
                K8sSandboxConfig {
                    api_url,
                    namespace: "ns".into(),
                    warm_pool: "wp".into(),
                    bearer_token: "tok".into(),
                    token_file: None,
                    ca_cert_pem: None,
                    worker_port: port,
                    control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                    claim_timeout: Duration::from_secs(2),
                    worker_auth_token: None,
                },
                reg,
            )
            .unwrap()
            .with_max_concurrent_claims(max_claims)
            .with_max_claims_per_run(max_claims)
            .with_claim_queue_timeout(Duration::from_secs(2)),
        );
        (tmp, r)
    };
    let mk_step_359 = |id: &str, iso: sumex_core::IsolationTier, timeout_ms: u64| StepSpec {
        id: id.into(),
        name: None,
        depends_on: vec![],
        stage: sumex_core::Stage::PrePr,
        command: vec!["true".into()],
        commands: vec![],
        workdir: String::new(),
        inputs: vec![],
        interface_inputs: vec![],
        outputs: vec![],
        env: std::collections::BTreeMap::new(),
        env_allowlist: vec![],
        cache_policy: sumex_core::CachePolicy::ReadOnly,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        resources: sumex_core::ResourceLimits {
            timeout_ms,
            ..Default::default()
        },
        isolation: iso,
        flakiness: sumex_core::FlakinessConfig::default(),
        distiller: sumex_core::DistillerKind::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        services: vec![],
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        schedule: None,
    };

    let ws = tempfile::tempdir().unwrap();

    // A. Circular self-deadlock (RES-C1): max_concurrent_claims == 1 mixed wave.
    let create_ent_a = Arc::new(Notify::new());
    let create_gate_a = Arc::new(Notify::new());
    let (st_a, url_a, k8s_a) =
        spawn_k8s_359(Some(create_ent_a.clone()), Some(create_gate_a.clone())).await;
    let (port_a, w_a) = spawn_worker_359(Worker359 {
        max_slots: 1,
        step_entered: HashMap::new(),
        step_gate: HashMap::new(),
        ping_entered: None,
        ping_gate: None,
        active_long_at_ping: Arc::new(AtomicUsize::new(0)),
        lease_probe: Arc::new(tokio::sync::Mutex::new(None)),
    })
    .await;
    let (_tmp_a, r_a) = mk_runner_359(url_a, port_a, 1).await;
    let ctx_a = StepDispatchContext {
        run_id: Some("run_359_a".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let r_a1 = Arc::clone(&r_a);
    let ws_a1 = ws.path().to_path_buf();
    let ctx_a1 = ctx_a.clone();
    let h_auto = tokio::spawn(async move {
        r_a1.execute_step_with_context(
            &ws_a1,
            &mk_step_359("auto-1", sumex_core::IsolationTier::Auto, 5_000),
            &ctx_a1,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), create_ent_a.notified())
        .await
        .expect("auto step must enter claim creation");
    let r_a2 = Arc::clone(&r_a);
    let ws_a2 = ws.path().to_path_buf();
    let ctx_a2 = ctx_a.clone();
    let h_strict = tokio::spawn(async move {
        r_a2.execute_step_with_context(
            &ws_a2,
            &mk_step_359("strict-1", sumex_core::IsolationTier::EphemeralVm, 5_000),
            &ctx_a2,
        )
        .await
    });
    let wait_dl = tokio::time::Instant::now() + Duration::from_secs(2);
    while r_a.claim_waiters.load(Ordering::Acquire) == 0 {
        assert!(
            tokio::time::Instant::now() < wait_dl,
            "strict waiter did not queue"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    create_gate_a.notify_waiters();
    let (res_auto, res_strict) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(h_auto, h_strict)
    })
    .await
    .expect("mixed wave under max_concurrent_claims == 1 must not self-deadlock");
    assert_eq!(res_auto.unwrap().unwrap().exit_code, 0);
    assert_eq!(res_strict.unwrap().unwrap().exit_code, 0);
    assert_eq!(st_a.creates.load(Ordering::SeqCst), 2);
    assert_eq!(st_a.deletes.load(Ordering::SeqCst), 2);
    assert_eq!(r_a.pool_b_snapshot().claims_in_flight, 0);

    // evict_run_lease_claim spares busy claim (in_flight_steps == 1) while evicting idle sibling.
    let mk_ev_claim = |name: &str, in_flight: usize| {
        let ch = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let g = SandboxClaimGuard::new(
            r_a.client.clone(),
            r_a.claim_item_url(name),
            r_a.tokens.clone(),
            name.into(),
        )
        .with_live_claims(Arc::clone(&r_a.live_claim_names));
        Arc::new(ActiveRunClaim {
            claim_name: name.into(),
            sandbox_name: name.into(),
            client: pb::worker_node_service_client::WorkerNodeServiceClient::new(ch),
            dispatch_slots: Some(dispatch_slots_for_worker(1)),
            in_flight_steps: Arc::new(AtomicUsize::new(in_flight)),
            draining_for_yield: AtomicBool::new(false),
            evict_when_idle: AtomicBool::new(false),
            in_flight_guard: std::sync::Mutex::new(Some(ClaimsInFlightGuard::enter(Arc::clone(
                &r_a.claims_in_flight,
            )))),
            guard: std::sync::Mutex::new(Some(g)),
        })
    };
    let ev_lease = Arc::new(RunSandboxLease {
        state: std::sync::Mutex::new(RunLeaseInner {
            active: vec![mk_ev_claim("claim-busy", 1), mk_ev_claim("claim-idle", 0)],
            ..Default::default()
        }),
        notify: Notify::new(),
    });
    r_a.run_leases
        .lock()
        .await
        .insert("run_evict_mix".into(), Arc::clone(&ev_lease));
    let del_before = st_a.deletes.load(Ordering::SeqCst);
    r_a.evict_run_lease_claim("run_evict_mix").await;
    assert_eq!(st_a.deletes.load(Ordering::SeqCst), del_before + 1);
    {
        let inner = ev_lease.state.lock().unwrap();
        assert_eq!(inner.active.len(), 1);
        assert_eq!(inner.active[0].claim_name, "claim-busy");
    }
    r_a.release_run_lease("run_evict_mix").await;
    assert_eq!(st_a.deletes.load(Ordering::SeqCst), del_before + 2);
    k8s_a.abort();
    w_a.abort();

    // B. Bounded long-sibling handoff without snap-back + ActiveLongStepGuard before ping.
    let s1_ent = Arc::new(Notify::new());
    let s1_gate = Arc::new(Notify::new());
    let s2_ent = Arc::new(Notify::new());
    let s2_gate = Arc::new(Notify::new());
    let active_long_at_ping = Arc::new(AtomicUsize::new(0));
    let lease_probe = Arc::new(tokio::sync::Mutex::new(None));
    let mut step_entered = HashMap::new();
    let mut step_gate = HashMap::new();
    step_entered.insert("long-1".into(), s1_ent.clone());
    step_gate.insert("long-1".into(), s1_gate.clone());
    step_entered.insert("long-2".into(), s2_ent.clone());
    step_gate.insert("long-2".into(), s2_gate.clone());
    let (st_b, url_b, k8s_b) = spawn_k8s_359(None, None).await;
    let (port_b, w_b) = spawn_worker_359(Worker359 {
        max_slots: 1,
        step_entered,
        step_gate,
        ping_entered: None,
        ping_gate: None,
        active_long_at_ping: active_long_at_ping.clone(),
        lease_probe: lease_probe.clone(),
    })
    .await;
    let (_tmp_b, r_b_raw) = mk_runner_359(url_b, port_b, 1).await;
    let r_b = Arc::new(
        Arc::try_unwrap(r_b_raw)
            .ok()
            .unwrap()
            .with_claim_queue_timeout(Duration::from_millis(120))
            .with_active_wait_hard_cap(Duration::from_secs(5)),
    );
    let ctx_b = StepDispatchContext {
        run_id: Some("run_359_b".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let h_l1 = {
        let r = Arc::clone(&r_b);
        let p = ws.path().to_path_buf();
        let c = ctx_b.clone();
        tokio::spawn(async move {
            r.execute_step_with_context(
                &p,
                &mk_step_359("long-1", sumex_core::IsolationTier::Auto, 65_000),
                &c,
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(2), s1_ent.notified())
        .await
        .unwrap();
    let l_b = r_b
        .run_leases
        .lock()
        .await
        .get("run_359_b")
        .cloned()
        .unwrap();
    *lease_probe.lock().await = Some(Arc::clone(&l_b));
    let h_l2 = {
        let r = Arc::clone(&r_b);
        let p = ws.path().to_path_buf();
        let c = ctx_b.clone();
        tokio::spawn(async move {
            r.execute_step_with_context(
                &p,
                &mk_step_359("long-2", sumex_core::IsolationTier::Auto, 65_000),
                &c,
            )
            .await
        })
    };
    let h_l3 = {
        let r = Arc::clone(&r_b);
        let p = ws.path().to_path_buf();
        let c = ctx_b.clone();
        tokio::spawn(async move {
            r.execute_step_with_context(
                &p,
                &mk_step_359("long-3", sumex_core::IsolationTier::Auto, 70_000),
                &c,
            )
            .await
        })
    };
    // Sleep longer than 2 * wait_timeout (240ms) so base_hard_deadline has passed.
    tokio::time::sleep(Duration::from_millis(320)).await;
    s1_gate.notify_one();
    assert_eq!(h_l1.await.unwrap().unwrap().exit_code, 0);
    tokio::time::timeout(Duration::from_secs(2), s2_ent.notified())
        .await
        .expect("long-2 must acquire claim after long-1");
    assert!(
        active_long_at_ping.load(Ordering::SeqCst) >= 1,
        "ActiveLongStepGuard must be entered before probe_existing_claim_ping"
    );
    {
        let inner = l_b.state.lock().unwrap();
        assert!(
            inner
                .active_long_step_deadlines
                .iter()
                .any(|&(_, dl)| dl > Instant::now()),
            "ProbeExisting ActiveLongStepGuard deadline must be in the future (Instant::now() + execute_timeout)"
        );
    }
    s2_gate.notify_one();
    assert_eq!(h_l2.await.unwrap().unwrap().exit_code, 0);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), h_l3)
            .await
            .expect("long-3 must not snap back to expired base_hard_deadline")
            .unwrap()
            .unwrap()
            .exit_code,
        0
    );
    r_b.release_run_lease("run_359_b").await;
    assert_eq!(st_b.creates.load(Ordering::SeqCst), 1);
    assert_eq!(st_b.deletes.load(Ordering::SeqCst), 1);
    k8s_b.abort();
    w_b.abort();

    // C. Half-open probe stall (RES-H3): do not hold probe guard while blocked on claim_semaphore.
    let (st_c, url_c, k8s_c) = spawn_k8s_359(None, None).await;
    let (port_c, w_c) = spawn_worker_359(Worker359 {
        max_slots: 1,
        step_entered: HashMap::new(),
        step_gate: HashMap::new(),
        ping_entered: None,
        ping_gate: None,
        active_long_at_ping: Arc::new(AtomicUsize::new(0)),
        lease_probe: Arc::new(tokio::sync::Mutex::new(None)),
    })
    .await;
    let (_tmp_c, r_c_raw) = mk_runner_359(url_c, port_c, 1).await;
    let r_c = Arc::new(Arc::try_unwrap(r_c_raw).ok().unwrap().with_circuit_breaker(
        1,
        Duration::from_millis(60),
        Duration::from_millis(60),
    ));
    st_c.fail_create.store(true, Ordering::Release);
    assert!(r_c.acquire_new_active_claim(false).await.is_err());
    // 500 keeps guard armed and issues a best-effort cleanup DELETE.
    let del_c_after_500 = st_c.deletes.load(Ordering::SeqCst);
    assert_eq!(del_c_after_500, 1);
    // While hard-open and permit held, caller fails fast with circuit breaker open.
    let held_c = r_c.claim_semaphore.clone().acquire_owned().await.unwrap();
    let err_open = match tokio::time::timeout(
        Duration::from_millis(200),
        r_c.acquire_new_active_claim(false),
    )
    .await
    .expect("hard-open circuit must fail fast without waiting for permit")
    {
        Err(e) => e.to_string(),
        Ok(_) => panic!("hard-open circuit must reject claim acquisition"),
    };
    assert!(err_open.contains("circuit breaker open"), "got: {err_open}");
    // After backoff expires (half-open), Task A blocked on claim_semaphore must NOT hold _probe_guard.
    tokio::time::sleep(Duration::from_millis(80)).await;
    st_c.fail_create.store(false, Ordering::Release);
    let r_c_wait = Arc::clone(&r_c);
    let h_wait = tokio::spawn(async move { r_c_wait.acquire_new_active_claim(false).await });
    let cw_dl = tokio::time::Instant::now() + Duration::from_secs(2);
    while r_c.claim_waiters.load(Ordering::Acquire) == 0 {
        assert!(tokio::time::Instant::now() < cw_dl);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        r_c.circuit_breaker.check_open(Instant::now()).is_ok(),
        "half-open probe guard must not be held while waiting on claim_semaphore"
    );
    drop(held_c);
    let (claimed_c, _) = match tokio::time::timeout(Duration::from_secs(2), h_wait)
        .await
        .unwrap()
        .unwrap()
    {
        Ok(pair) => pair,
        Err(e) => panic!("expected claim acquisition after permit release: {e}"),
    };
    claimed_c.cleanup().await;
    assert_eq!(st_c.deletes.load(Ordering::SeqCst), del_c_after_500 + 1);
    k8s_c.abort();
    w_c.abort();

    // D. Multi-slot cancellation & idempotent cleanup even with sibling Arc clones alive.
    let (st_d, url_d, k8s_d) = spawn_k8s_359(None, None).await;
    let m1_ent = Arc::new(Notify::new());
    let m1_gate = Arc::new(Notify::new());
    let m2_ent = Arc::new(Notify::new());
    let m2_gate = Arc::new(Notify::new());
    let mut se_d = HashMap::new();
    let mut sg_d = HashMap::new();
    se_d.insert("ms-d1".into(), m1_ent.clone());
    sg_d.insert("ms-d1".into(), m1_gate.clone());
    se_d.insert("ms-d2".into(), m2_ent.clone());
    sg_d.insert("ms-d2".into(), m2_gate.clone());
    let (port_d, w_d) = spawn_worker_359(Worker359 {
        max_slots: 2,
        step_entered: se_d,
        step_gate: sg_d,
        ping_entered: None,
        ping_gate: None,
        active_long_at_ping: Arc::new(AtomicUsize::new(0)),
        lease_probe: Arc::new(tokio::sync::Mutex::new(None)),
    })
    .await;
    let (_tmp_d, r_d) = mk_runner_359(url_d, port_d, 1).await;
    // D1: cleanup_active_claim_arc deletes and is idempotent even while another Arc clone exists.
    let (raw_d, _) = r_d.acquire_new_active_claim(false).await.unwrap();
    let arc_d = Arc::new(raw_d);
    let sibling_d = Arc::clone(&arc_d);
    assert_eq!(r_d.pool_b_snapshot().claims_in_flight, 1);
    arc_d.cleanup().await;
    assert_eq!(st_d.deletes.load(Ordering::SeqCst), 1);
    assert_eq!(r_d.pool_b_snapshot().claims_in_flight, 0);
    arc_d.cleanup().await;
    drop(sibling_d);
    assert_eq!(st_d.deletes.load(Ordering::SeqCst), 1);

    // D2: aborting one step on a 2-slot active claim synchronously registers cleanup & deletes once.
    let ctx_d = StepDispatchContext {
        run_id: Some("run_359_d".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let h_d1 = {
        let r = Arc::clone(&r_d);
        let p = ws.path().to_path_buf();
        let c = ctx_d.clone();
        tokio::spawn(async move {
            r.execute_step_with_context(
                &p,
                &mk_step_359("ms-d1", sumex_core::IsolationTier::Auto, 5_000),
                &c,
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(2), m1_ent.notified())
        .await
        .unwrap();
    let h_d2 = {
        let r = Arc::clone(&r_d);
        let p = ws.path().to_path_buf();
        let c = ctx_d.clone();
        tokio::spawn(async move {
            r.execute_step_with_context(
                &p,
                &mk_step_359("ms-d2", sumex_core::IsolationTier::Auto, 5_000),
                &c,
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(2), m2_ent.notified())
        .await
        .unwrap();
    // D2: aborting one step on a 2-slot active claim preserves the claim for live sibling
    // `ms-d2` until `ms-d2` finishes, then evicts and deletes the tainted claim once idle (#406).
    let del_d_before = st_d.deletes.load(Ordering::SeqCst);
    h_d1.abort();
    let _ = h_d1.await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        st_d.deletes.load(Ordering::SeqCst),
        del_d_before,
        "aborting one sibling must preserve shared multi-slot claim while sibling runs"
    );
    assert_eq!(r_d.pool_b_snapshot().claims_in_flight, 1);
    m2_gate.notify_one();
    assert!(
        h_d2.await.unwrap().is_ok(),
        "surviving sibling ms-d2 must complete cleanly"
    );
    r_d.drain_claim_cleanups(Duration::from_secs(2)).await;
    assert_eq!(st_d.deletes.load(Ordering::SeqCst), del_d_before + 1);
    assert_eq!(r_d.pool_b_snapshot().claims_in_flight, 0);
    k8s_d.abort();
    w_d.abort();
}

#[tokio::test]
async fn issue_406_pool_b_sibling_cancel_and_non_fatal_error_preserve_shared_claim_until_idle() {
    use tokio::sync::Notify;

    struct ConfigurableWorker {
        step_entered: HashMap<String, Arc<Notify>>,
        step_gate: HashMap<String, Arc<Notify>>,
        step_error: HashMap<String, tonic::Status>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for ConfigurableWorker {
        async fn ping(
            &self,
            _: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "sb-406".into(),
                backend: "local".into(),
                kernel_release: "6.1".into(),
                ready: true,
                max_slots: 2,
            }))
        }
        async fn execute_remote_step(
            &self,
            req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            let step: sumex_core::StepSpec =
                serde_json::from_str(&req.into_inner().step_spec_json).unwrap();
            if let Some(ent) = self.step_entered.get(&step.id) {
                ent.notify_one();
            }
            if let Some(gate) = self.step_gate.get(&step.id) {
                gate.notified().await;
            }
            if let Some(st) = self.step_error.get(&step.id) {
                return Err(st.clone());
            }
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                worker_id: "sb-406".into(),
                ..Default::default()
            }))
        }
    }

    assert!(is_fatal_pod_loss_status(&Status::unavailable("gone")));
    assert!(is_fatal_pod_loss_status(&Status::internal(
        "process OOMKilled by cgroup"
    )));
    assert!(is_fatal_pod_loss_status(&Status::unknown(
        "transport error: connection reset"
    )));
    assert!(!is_fatal_pod_loss_status(&Status::deadline_exceeded(
        "step timed out"
    )));
    assert!(!is_fatal_pod_loss_status(&Status::invalid_argument(
        "bad spec"
    )));

    let ws = tempfile::tempdir().unwrap();
    let mk_step = |id: &str| {
        let mut s = crate::cluster::tests::mk_test_step(id, vec!["true"]);
        s.cache_policy = sumex_core::CachePolicy::Disabled;
        s.resources.timeout_ms = 5_000;
        s
    };

    let spawn_case = |step_entered: HashMap<String, Arc<Notify>>,
                      step_gate: HashMap<String, Arc<Notify>>,
                      step_error: HashMap<String, tonic::Status>| async move {
        let deletes = Arc::new(AtomicUsize::new(0));
        let dels = Arc::clone(&deletes);
        let k8s_app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                axum::routing::post(|| async { Json(json!({ "metadata": { "name": "c-406" } })) }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                axum::routing::get(|| async {
                    Json(json!({
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "True" }],
                            "sandbox": { "name": "sb-406", "podIPs": ["127.0.0.1"] }
                        }
                    }))
                })
                .delete(move || {
                    let d = Arc::clone(&dels);
                    async move {
                        d.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "status": "Success" }))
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
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(
                        ConfigurableWorker {
                            step_entered,
                            step_gate,
                            step_error,
                        },
                    ),
                )
                .serve_with_incoming(inc)
                .await;
        });
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(tmp.path()).await.unwrap();
        let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
        let runner = Arc::new(
            K8sSandboxPoolRunner::new(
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
            .unwrap()
            .with_run_scoped_leases(true)
            .with_max_concurrent_claims(1),
        );
        (tmp, deletes, runner, k8s_srv, w_srv)
    };

    // (a) Non-fatal InvalidArgument preserves claim for live sibling until idle.
    let a_ent = Arc::new(Notify::new());
    let b_ent = Arc::new(Notify::new());
    let a_gate = Arc::new(Notify::new());
    let b_gate = Arc::new(Notify::new());
    let (_t1, del1, r1, k1, w1) = spawn_case(
        HashMap::from([("a".into(), a_ent.clone()), ("b".into(), b_ent.clone())]),
        HashMap::from([("a".into(), a_gate.clone()), ("b".into(), b_gate.clone())]),
        HashMap::from([("a".into(), Status::invalid_argument("bad step arg"))]),
    )
    .await;
    let ctx1 = StepDispatchContext {
        run_id: Some("run_406_nonfatal".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let ha = tokio::spawn({
        let (r, p, c) = (Arc::clone(&r1), ws.path().to_path_buf(), ctx1.clone());
        async move { r.execute_step_with_context(&p, &mk_step("a"), &c).await }
    });
    tokio::time::timeout(Duration::from_secs(2), a_ent.notified())
        .await
        .unwrap();
    let hb = tokio::spawn({
        let (r, p, c) = (Arc::clone(&r1), ws.path().to_path_buf(), ctx1.clone());
        async move { r.execute_step_with_context(&p, &mk_step("b"), &c).await }
    });
    tokio::time::timeout(Duration::from_secs(2), b_ent.notified())
        .await
        .unwrap();
    a_gate.notify_one();
    assert!(ha.await.unwrap().is_err());
    assert_eq!(
        del1.load(Ordering::SeqCst),
        0,
        "non-fatal error must spare sibling"
    );
    b_gate.notify_one();
    assert!(hb.await.unwrap().is_ok());
    r1.drain_claim_cleanups(Duration::from_secs(2)).await;
    assert_eq!(
        del1.load(Ordering::SeqCst),
        1,
        "tainted claim must delete once idle"
    );
    k1.abort();
    w1.abort();

    // (b) Fatal OOMKilled error evicts shared claim immediately even while sibling is live.
    let fa_ent = Arc::new(Notify::new());
    let fb_ent = Arc::new(Notify::new());
    let fa_gate = Arc::new(Notify::new());
    let fb_gate = Arc::new(Notify::new());
    let (_t2, del2, r2, k2, w2) = spawn_case(
        HashMap::from([("a".into(), fa_ent.clone()), ("b".into(), fb_ent.clone())]),
        HashMap::from([("a".into(), fa_gate.clone()), ("b".into(), fb_gate.clone())]),
        HashMap::from([("a".into(), Status::internal("container OOMKilled"))]),
    )
    .await;
    let ctx2 = StepDispatchContext {
        run_id: Some("run_406_fatal".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let hfa = tokio::spawn({
        let (r, p, c) = (Arc::clone(&r2), ws.path().to_path_buf(), ctx2.clone());
        async move { r.execute_step_with_context(&p, &mk_step("a"), &c).await }
    });
    tokio::time::timeout(Duration::from_secs(2), fa_ent.notified())
        .await
        .unwrap();
    let hfb = tokio::spawn({
        let (r, p, c) = (Arc::clone(&r2), ws.path().to_path_buf(), ctx2.clone());
        async move { r.execute_step_with_context(&p, &mk_step("b"), &c).await }
    });
    tokio::time::timeout(Duration::from_secs(2), fb_ent.notified())
        .await
        .unwrap();
    fa_gate.notify_one();
    assert!(hfa.await.unwrap().is_err());
    r2.drain_claim_cleanups(Duration::from_secs(2)).await;
    assert_eq!(
        del2.load(Ordering::SeqCst),
        1,
        "fatal pod loss must evict immediately"
    );
    fb_gate.notify_one();
    let _ = hfb.await;
    k2.abort();
    w2.abort();

    // (c) Aborting both siblings deletes on the final abort synchronously.
    let ca_ent = Arc::new(Notify::new());
    let cb_ent = Arc::new(Notify::new());
    let ca_gate = Arc::new(Notify::new());
    let cb_gate = Arc::new(Notify::new());
    let (_t3, del3, r3, k3, w3) = spawn_case(
        HashMap::from([("a".into(), ca_ent.clone()), ("b".into(), cb_ent.clone())]),
        HashMap::from([("a".into(), ca_gate.clone()), ("b".into(), cb_gate.clone())]),
        HashMap::new(),
    )
    .await;
    let ctx3 = StepDispatchContext {
        run_id: Some("run_406_both_abort".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let hca = tokio::spawn({
        let (r, p, c) = (Arc::clone(&r3), ws.path().to_path_buf(), ctx3.clone());
        async move { r.execute_step_with_context(&p, &mk_step("a"), &c).await }
    });
    tokio::time::timeout(Duration::from_secs(2), ca_ent.notified())
        .await
        .unwrap();
    let hcb = tokio::spawn({
        let (r, p, c) = (Arc::clone(&r3), ws.path().to_path_buf(), ctx3.clone());
        async move { r.execute_step_with_context(&p, &mk_step("b"), &c).await }
    });
    tokio::time::timeout(Duration::from_secs(2), cb_ent.notified())
        .await
        .unwrap();
    hca.abort();
    let _ = hca.await;
    assert_eq!(del3.load(Ordering::SeqCst), 0);
    hcb.abort();
    let _ = hcb.await;
    assert!(r3.pending_cleanup_task_count().await >= 1);
    r3.drain_claim_cleanups(Duration::from_secs(2)).await;
    assert_eq!(del3.load(Ordering::SeqCst), 1);
    assert_eq!(r3.pool_b_snapshot().claims_in_flight, 0);
    k3.abort();
    w3.abort();
}
