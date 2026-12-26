// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn tiered_runner_selects_pool_by_risk_stage_and_explicit_override() {
    let warm: Arc<dyn SandboxRunner> = Arc::new(LocalIsolatedRunner);
    struct MockEph;
    #[async_trait]
    impl SandboxRunner for MockEph {
        fn backend_name(&self) -> &'static str {
            "k8s_agent_sandbox_kata"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _s: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            unreachable!()
        }
    }
    let eph: Arc<dyn SandboxRunner> = Arc::new(MockEph);
    let tiered = TieredClusterRunner::new(warm.clone(), Some(eph));
    assert_eq!(tiered.backend_name(), "tiered_cluster_multi_pool");

    let mut step = mk_test_step("build", vec!["echo", "ok"]);
    assert_eq!(
        tiered.select_tier(&step, "LOW").backend_name(),
        "local_isolated"
    );
    assert_eq!(
        tiered.select_tier(&step, "HIGH").backend_name(),
        "k8s_agent_sandbox_kata"
    );

    step.stage = Stage::Release;
    assert_eq!(
        tiered.select_tier(&step, "LOW").backend_name(),
        "k8s_agent_sandbox_kata"
    );

    step.isolation = IsolationTier::Warm;
    assert_eq!(
        tiered.select_tier(&step, "HIGH").backend_name(),
        "k8s_agent_sandbox_kata"
    );
    step.stage = Stage::PrePr;
    assert_eq!(
        tiered.select_tier(&step, "MEDIUM").backend_name(),
        "local_isolated"
    );
    assert_eq!(
        tiered.select_tier(&step, "LOW").backend_name(),
        "local_isolated"
    );

    step.stage = Stage::PrePr;
    step.isolation = IsolationTier::EphemeralVm;
    assert_eq!(
        tiered.select_tier(&step, "LOW").backend_name(),
        "k8s_agent_sandbox_kata"
    );

    let warm_only = TieredClusterRunner::new(warm, None);
    assert_eq!(warm_only.backend_name(), "local_isolated");
    assert_eq!(
        warm_only.select_tier(&step, "HIGH").backend_name(),
        "local_isolated"
    );
}

#[tokio::test]
async fn wave_a2_pool_b_fail_closed_for_fork_and_ephemeral_vm() {
    struct MockBackend(&'static str);
    #[async_trait]
    impl SandboxRunner for MockBackend {
        fn backend_name(&self) -> &'static str {
            self.0
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _s: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: vec![],
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: self.0.into(),
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                compile_cache_seed_outcome: None,
                compile_cache_seed_ms: 0,
                compiler_cache_hits: 0,
                compiler_cache_misses: 0,
                seed_hydration_outcome: None,
                seed_hydration_ms: 0,
                mutant_cache_updates: Vec::new(),
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let warm: Arc<dyn SandboxRunner> = Arc::new(MockBackend("pool_a"));
    let eph: Arc<dyn SandboxRunner> = Arc::new(MockBackend("pool_b"));
    let mut warm_step = mk_test_step("build", vec!["echo", "ok"]);
    warm_step.isolation = IsolationTier::Warm;
    let mut eph_step = mk_test_step("release", vec!["echo", "ok"]);
    eph_step.isolation = IsolationTier::EphemeralVm;
    let untrusted_ctx = StepDispatchContext {
        risk_level: "LOW".into(),
        require_ephemeral_vm: true,
        ..Default::default()
    };

    // Untrusted fork PR overrides IsolationTier::Warm and routes to Pool B.
    let with_eph = TieredClusterRunner::new(warm.clone(), Some(eph.clone()));
    assert_eq!(
        with_eph
            .select_tier_checked(&warm_step, "LOW", true)
            .unwrap()
            .backend_name(),
        "pool_b"
    );
    assert_eq!(
        with_eph
            .execute_step_with_context(dir.path(), &warm_step, &untrusted_ctx)
            .await
            .unwrap()
            .runner_backend,
        "pool_b"
    );
    assert_eq!(
        with_eph
            .select_tier_checked(&warm_step, "LOW", false)
            .unwrap()
            .backend_name(),
        "pool_a"
    );
    let mut auto_step = mk_test_step("auto-step", vec!["echo", "ok"]);
    auto_step.isolation = IsolationTier::Auto;
    // #300: allow_warm_trunk_routing only routes explicit Warm steps under HIGH risk; Auto/EphemeralVm/untrusted stay on Pool B.
    assert_eq!(
        with_eph
            .select_tier_checked_with_trunk(&warm_step, "HIGH", false, true)
            .unwrap()
            .backend_name(),
        "pool_a"
    );
    assert_eq!(
        with_eph
            .select_tier_checked_with_trunk(&warm_step, "HIGH", false, false)
            .unwrap()
            .backend_name(),
        "pool_b"
    );
    assert_eq!(
        with_eph
            .select_tier_checked_with_trunk(&auto_step, "HIGH", false, true)
            .unwrap()
            .backend_name(),
        "pool_b"
    );
    assert_eq!(
        with_eph
            .select_tier_checked_with_trunk(&eph_step, "HIGH", false, true)
            .unwrap()
            .backend_name(),
        "pool_b"
    );
    assert_eq!(
        with_eph
            .select_tier_checked_with_trunk(&warm_step, "HIGH", true, true)
            .unwrap()
            .backend_name(),
        "pool_b"
    );
    let trunk_warm_ctx = StepDispatchContext {
        risk_level: "HIGH".into(),
        allow_warm_trunk_routing: true,
        ..Default::default()
    };
    assert_eq!(
        with_eph
            .execute_step_with_context(dir.path(), &warm_step, &trunk_warm_ctx)
            .await
            .unwrap()
            .runner_backend,
        "pool_a"
    );
    assert_eq!(
        with_eph
            .execute_step_with_context(dir.path(), &auto_step, &trunk_warm_ctx)
            .await
            .unwrap()
            .runner_backend,
        "pool_b"
    );

    // Missing Pool B fails closed for both untrusted fork PR and EphemeralVm.
    let no_eph = TieredClusterRunner::new(warm.clone(), None);
    assert!(matches!(
        no_eph
            .execute_step_with_context(dir.path(), &warm_step, &untrusted_ctx)
            .await,
        Err(RunnerError::Remote(_))
    ));
    assert!(matches!(
        no_eph
            .execute_step_with_context(dir.path(), &eph_step, &StepDispatchContext::default())
            .await,
        Err(RunnerError::Remote(_))
    ));

    // HybridSpilloverRunner also routes untrusted Warm to Pool B and fails closed when absent.
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    let cfg = HybridSpilloverConfig {
        local_slots: 2,
        local_vcpus: 2,
        pool: "warm".into(),
        queue_for_autoscaler: true,
    };
    let hybrid_with_eph = HybridSpilloverRunner::new(
        warm.clone(),
        warm.clone(),
        Some(eph),
        reg.clone(),
        cfg.clone(),
    );
    assert_eq!(
        hybrid_with_eph
            .execute_step_with_context(dir.path(), &warm_step, &untrusted_ctx)
            .await
            .unwrap()
            .runner_backend,
        "pool_b"
    );
    let hybrid_no_eph = HybridSpilloverRunner::new(warm.clone(), warm, None, reg, cfg);
    assert!(matches!(
        hybrid_no_eph
            .execute_step_with_context(dir.path(), &warm_step, &untrusted_ctx)
            .await,
        Err(RunnerError::Remote(_))
    ));
    assert!(matches!(
        hybrid_no_eph
            .execute_step_with_context(dir.path(), &eph_step, &StepDispatchContext::default())
            .await,
        Err(RunnerError::Remote(_))
    ));
}

#[tokio::test]
async fn registry_dispatch_handles_spillover_l1_delta_sync_and_k8s_claim_lifecycle() {
    let srv_dir = tempfile::tempdir().unwrap();
    let w1_dir = tempfile::tempdir().unwrap();
    let w2_dir = tempfile::tempdir().unwrap();
    let eph_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();

    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    // Start ControlPlane WorkerRegistryServiceServer
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reg_addr: SocketAddr = reg_listener.local_addr().unwrap();
    let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
        WorkerRegistryGrpcService::new(registry.clone()),
    );
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
        let _ = Server::builder()
            .add_service(reg_svc)
            .serve_with_incoming(incoming)
            .await;
    });

    // Start two Pool A workers (max_slots=1 each) and one Pool B ephemeral Kata mock worker
    let spawn_worker = |wid: &str, dir: &Path, slots: usize| {
        let wid = wid.to_string();
        let l1 = Arc::new(L1CasStore::open(dir).unwrap());
        let svc = Arc::new(WorkerNodeServiceImpl::new(
            wid.clone(),
            Arc::new(LocalIsolatedRunner),
            l1,
            slots,
        ));
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(svc);
            tokio::spawn(async move {
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                let _ = Server::builder()
                    .add_service(srv)
                    .serve_with_incoming(incoming)
                    .await;
            });
            (wid, format!("http://{addr}"))
        }
    };

    let (w1_id, w1_ep) = spawn_worker("worker-1", w1_dir.path(), 1).await;
    let (w2_id, w2_ep) = spawn_worker("worker-2", w2_dir.path(), 1).await;
    let (_eph_id, eph_ep) = spawn_worker("kata-pod-1", eph_dir.path(), 1).await;
    let eph_port = eph_ep.rsplit(':').next().unwrap().parse::<u16>().unwrap();

    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w1_id.clone(),
        endpoint: w1_ep.clone(),
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 0,
        capacity_memory_mb: 0,
        boot_nonce: String::new(),
    });
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w2_id.clone(),
        endpoint: w2_ep.clone(),
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 0,
        capacity_memory_mb: 0,
        boot_nonce: String::new(),
    });
    assert!(registry.heartbeat(&pb::HeartbeatRequest {
        worker_id: w1_id.clone(),
        active_slots: 0,
        l1_cached_blobs: 0,
        pressure: None,
    }));
    assert!(!registry.heartbeat(&pb::HeartbeatRequest {
        worker_id: "missing".into(),
        active_slots: 0,
        l1_cached_blobs: 0,
        pressure: None,
    }));

    // Populate a 2-file workspace and verify parallel spillover + L1 incremental sync
    std::fs::write(ws_dir.path().join("a.txt"), "alpha\n").unwrap();
    std::fs::write(ws_dir.path().join("b.txt"), "beta\n").unwrap();
    let cp_url = format!("http://{reg_addr}");
    let warm_runner = Arc::new(
        RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url.clone())
            .with_no_worker_timeout(Duration::from_secs(2))
            .with_queue_timeout(Duration::from_secs(5)),
    );

    let mut slow_step = mk_test_step("s1", vec!["sh", "-c", "sleep 0.15 && cat a.txt"]);
    slow_step.outputs = vec!["out.txt".into()];
    let mut s2 = mk_test_step("s2", vec!["sh", "-c", "cat b.txt"]);
    s2.command = vec![
        "sh".into(),
        "-c".into(),
        "cat b.txt && echo produced > out.txt".into(),
    ];
    s2.outputs = vec!["out.txt".into()];

    let ctx = StepDispatchContext {
        repo_id: "org/repo-multi".into(),
        risk_level: "LOW".into(),
        ..StepDispatchContext::default()
    };
    let (r1, r2) = tokio::join!(
        warm_runner.execute_step_with_context(ws_dir.path(), &slow_step, &ctx),
        warm_runner.execute_step_with_context(ws_dir.path(), &s2, &ctx),
    );
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    assert_ne!(r1.worker_id, r2.worker_id);
    assert!(ws_dir.path().join("out.txt").exists());

    // Mock Kubernetes API Server for SandboxClaim -> Ready -> ExecuteRemoteStep -> Delete
    let claims: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let deleted_claims: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let claims_post = claims.clone();
    let claims_get = claims.clone();
    let claims_del = deleted_claims.clone();

    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-k8s-test/sandboxclaims",
            post(move |Json(payload): Json<Value>| {
                let c = claims_post.clone();
                async move {
                    let name = payload["metadata"]["name"].as_str().unwrap().to_string();
                    c.lock().unwrap().insert(name.clone(), "127.0.0.1".into());
                    Json(json!({ "metadata": { "name": name } }))
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-k8s-test/sandboxclaims/{name}",
            get(move |AxumPath(name): AxumPath<String>| {
                let c = claims_get.clone();
                async move {
                    let ip = c.lock().unwrap().get(&name).cloned().unwrap_or_default();
                    Json(json!({
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "True" }],
                            "sandbox": { "name": "kata-pod-1", "podIPs": [ip] }
                        }
                    }))
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-k8s-test/sandboxclaims/{name}",
            delete(move |AxumPath(name): AxumPath<String>| {
                let d = claims_del.clone();
                async move {
                    d.lock().unwrap().push(name);
                    Json(json!({ "status": "Success" }))
                }
            }),
        );

    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app).await;
    });

    let k8s_runner = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "sumex-k8s-test".into(),
                warm_pool: "sumex-kata-pool".into(),
                bearer_token: "test-sa-cred".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: eph_port,
                control_plane_advertise_url: cp_url,
                claim_timeout: Duration::from_secs(5),
                worker_auth_token: None,
            },
            registry.clone(),
        )
        .unwrap(),
    );
    let tiered = TieredClusterRunner::new(warm_runner, Some(k8s_runner));

    let high_risk_ctx = StepDispatchContext {
        repo_id: "org/repo-multi".into(),
        risk_level: "HIGH".into(),
        ..StepDispatchContext::default()
    };
    let rel_step = mk_test_step("eph", vec!["sh", "-c", "cat a.txt"]);
    let eph_out = tiered
        .execute_step_with_context(ws_dir.path(), &rel_step, &high_risk_ctx)
        .await
        .unwrap();
    assert_eq!(eph_out.exit_code, 0);
    assert_eq!(eph_out.runner_backend, "k8s_agent_sandbox_kata");
    assert_eq!(eph_out.worker_id.as_deref(), Some("kata-pod-1"));
    assert_eq!(deleted_claims.lock().unwrap().len(), 1);

    let snap = registry.snapshot();
    assert_eq!(snap.total_workers, 2);
    assert_eq!(snap.total_slots, 2);
    assert_eq!(snap.in_flight_slots, 0);
    assert_eq!(snap.queued_steps, 0);
    assert!(registry.deregister_worker(&w1_id));
    assert!(!registry.deregister_worker(&w1_id));
}

#[tokio::test]
async fn k8s_sandbox_connects_to_ipv6_pod_ip_endpoint() {
    let Ok(w_listener) = TcpListener::bind("[::1]:0").await else {
        return;
    };
    let w_port = w_listener.local_addr().unwrap().port();
    let w_dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "kata-ipv6".into(),
        Arc::new(LocalIsolatedRunner),
        l1,
        1,
    ));
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
        let _ = Server::builder()
            .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc))
            .serve_with_incoming(incoming)
            .await;
    });

    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            post(|| async { Json(json!({ "metadata": { "name": "claim" } })) }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            get(|| async {
                Json(json!({
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": "kata-ipv6", "podIPs": ["::1"] }
                    }
                }))
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            delete(|| async { Json(json!({ "status": "Success" })) }),
        );
    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app).await;
    });

    let srv_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let k8s = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k8s_addr}"),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: w_port,
            control_plane_advertise_url: "http://[::1]:50051".into(),
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap();

    let out = k8s
        .execute_step(ws_dir.path(), &mk_test_step("v6", vec!["printf", "v6-ok"]))
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"v6-ok");
}

#[tokio::test]
async fn k8s_sandbox_deletes_claim_when_cancelled_mid_wait() {
    let created_claims: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let deleted_claims: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let delete_notify = Arc::new(Notify::new());
    let get_started = Arc::new(Notify::new());

    let c_post = created_claims.clone();
    let c_del = deleted_claims.clone();
    let del_tx = delete_notify.clone();
    let get_tx = get_started.clone();

    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            post(move |Json(payload): Json<Value>| {
                let c = c_post.clone();
                async move {
                    let name = payload["metadata"]["name"].as_str().unwrap().to_string();
                    c.lock().unwrap().push(name.clone());
                    Json(json!({ "metadata": { "name": name } }))
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            get(move || {
                let g = get_tx.clone();
                async move {
                    g.notify_waiters();
                    Json(json!({
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "False" }]
                        }
                    }))
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            delete(move |AxumPath(name): AxumPath<String>| {
                let d = c_del.clone();
                let n = del_tx.clone();
                async move {
                    d.lock().unwrap().push(name);
                    n.notify_waiters();
                    Json(json!({ "status": "Success" }))
                }
            }),
        );

    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app).await;
    });

    let srv_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let k8s = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k8s_addr}"),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(10),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap();

    let step = mk_test_step("cancel-me", vec!["echo", "hi"]);
    let del_wait = delete_notify.notified();
    tokio::pin!(del_wait);
    del_wait.as_mut().enable();
    {
        let fut = k8s.execute_step(ws_dir.path(), &step);
        tokio::select! {
            _ = fut => panic!("expected cancellation before claim becomes ready"),
            _ = get_started.notified() => {}
        }
    }

    tokio::time::timeout(Duration::from_secs(2), del_wait)
        .await
        .expect("Drop cleanup guard must delete SandboxClaim upon cancellation");
    let created = created_claims.lock().unwrap().clone();
    let deleted = deleted_claims.lock().unwrap().clone();
    assert_eq!(created.len(), 1);
    assert_eq!(deleted, created);
}

#[tokio::test]
async fn k8s_sandbox_wait_fails_fast_on_auth_or_not_found_and_backs_off() {
    use axum::http::StatusCode;
    let poll_mode = Arc::new(AtomicU32::new(401));
    let poll_count = Arc::new(AtomicU32::new(0));
    let deleted_claims: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let mode_get = poll_mode.clone();
    let count_get = poll_count.clone();
    let mode_pod = poll_mode.clone();
    let del_vec = deleted_claims.clone();

    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            post(|| async { Json(json!({ "metadata": { "name": "c1" } })) }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            get(move || {
                let m = mode_get.load(Ordering::Acquire);
                let c = count_get.clone();
                async move {
                    c.fetch_add(1, Ordering::Relaxed);
                    match m {
                        401 => (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "message": "unauthorized" })),
                        ),
                        403 => (
                            StatusCode::FORBIDDEN,
                            Json(json!({ "message": "forbidden" })),
                        ),
                        404 => (StatusCode::NOT_FOUND, Json(json!({ "message": "missing" }))),
                        201 => (
                            StatusCode::OK,
                            Json(json!({
                                "status": {
                                    "conditions": [{ "type": "Ready", "status": "True" }],
                                    "sandbox": { "name": "pod-denied" }
                                }
                            })),
                        ),
                        503 => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({ "message": "api server busy" })),
                        ),
                        _ => (
                            StatusCode::OK,
                            Json(json!({
                                "status": {
                                    "conditions": [{ "type": "Ready", "status": "False" }]
                                }
                            })),
                        ),
                    }
                }
            }),
        )
        .route(
            "/api/v1/namespaces/ns/pods/{pod}",
            get(move || {
                let m = mode_pod.load(Ordering::Acquire);
                async move {
                    if m == 201 {
                        (
                            StatusCode::FORBIDDEN,
                            Json(json!({ "message": "pods forbidden" })),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "message": "not found" })),
                        )
                    }
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            delete(move |AxumPath(name): AxumPath<String>| {
                let d = del_vec.clone();
                async move {
                    d.lock().unwrap().push(name);
                    Json(json!({ "status": "Success" }))
                }
            }),
        );

    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app).await;
    });

    let srv_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let k8s = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k8s_addr}"),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        registry.clone(),
    )
    .unwrap()
    .with_circuit_breaker(0, Duration::ZERO, Duration::ZERO);

    let step = mk_test_step("ff", vec!["echo", "hi"]);
    for (mode, expected_substr) in [(401, "401"), (403, "403"), (404, "404"), (201, "403")] {
        poll_mode.store(mode, Ordering::Release);
        poll_count.store(0, Ordering::Release);
        let started = Instant::now();
        let err = k8s.execute_step(ws_dir.path(), &step).await.unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "mode {mode} did not fail fast (took {:?})",
            started.elapsed()
        );
        assert!(
            err.to_string().contains(expected_substr),
            "mode {mode} expected '{expected_substr}' in error: {err}"
        );
        assert_eq!(poll_count.load(Ordering::Acquire), 1);
    }

    // Verify exponential backoff instead of 15ms tight polling loop over 350ms.
    let k8s_backoff = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k8s_addr}"),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_millis(350),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap();
    poll_mode.store(200, Ordering::Release);
    poll_count.store(0, Ordering::Release);
    let _ = k8s_backoff
        .execute_step(ws_dir.path(), &step)
        .await
        .unwrap_err();
    let polls = poll_count.load(Ordering::Acquire);
    assert!(
        polls <= 8,
        "expected exponential backoff (<= 8 polls in 350ms), got {polls}"
    );

    // Verify 503 is treated as retryable (multiple polls before timeout).
    poll_mode.store(503, Ordering::Release);
    poll_count.store(0, Ordering::Release);
    let _ = k8s_backoff
        .execute_step(ws_dir.path(), &step)
        .await
        .unwrap_err();
    assert!(
        poll_count.load(Ordering::Acquire) >= 2,
        "expected 503 to be retried with backoff"
    );
}

#[tokio::test]
async fn k8s_sandbox_delete_claim_verifies_http_status() {
    use axum::http::StatusCode;
    let del_status = Arc::new(AtomicU32::new(200));
    let st_clone = del_status.clone();

    let k8s_app = Router::new().route(
        "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
        delete(move || {
            let code = st_clone.load(Ordering::Acquire);
            async move {
                let status = StatusCode::from_u16(code as u16).unwrap();
                (status, Json(json!({ "statusCode": code })))
            }
        }),
    );
    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app).await;
    });

    let srv_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let k8s = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k8s_addr}"),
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

    for ok_code in [200, 204, 404] {
        del_status.store(ok_code, Ordering::Release);
        k8s.delete_claim_checked("claim-ok")
            .await
            .unwrap_or_else(|e| panic!("status {ok_code} should succeed, got {e}"));
    }

    for err_code in [401, 403, 429, 500] {
        del_status.store(err_code, Ordering::Release);
        let err = k8s.delete_claim_checked("claim-err").await.unwrap_err();
        assert!(
            err.to_string().contains(&err_code.to_string()),
            "status {err_code} expected in error: {err}"
        );
    }
}

#[tokio::test]
async fn issue_217_k8s_max_concurrent_claims_defaults_clamps_and_enforces_fifo() {
    assert_eq!(DEFAULT_K8S_MAX_CONCURRENT_CLAIMS, 2);

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    #[derive(Clone)]
    struct FifoMockState {
        seq: Arc<std::sync::atomic::AtomicUsize>,
        claim_nums: Arc<Mutex<HashMap<String, usize>>>,
        created_1: Arc<tokio::sync::Notify>,
        created_2: Arc<tokio::sync::Notify>,
        release_1: Arc<tokio::sync::Notify>,
        release_2: Arc<tokio::sync::Notify>,
        release_3: Arc<tokio::sync::Notify>,
    }

    let state = FifoMockState {
        seq: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        claim_nums: Arc::new(Mutex::new(HashMap::new())),
        created_1: Arc::new(tokio::sync::Notify::new()),
        created_2: Arc::new(tokio::sync::Notify::new()),
        release_1: Arc::new(tokio::sync::Notify::new()),
        release_2: Arc::new(tokio::sync::Notify::new()),
        release_3: Arc::new(tokio::sync::Notify::new()),
    };

    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-fifo/sandboxclaims",
            post({
                let s = state.clone();
                move |Json(body): Json<Value>| {
                    let s = s.clone();
                    async move {
                        let name = body["metadata"]["name"].as_str().unwrap().to_string();
                        let idx = s.seq.fetch_add(1, Ordering::SeqCst) + 1;
                        s.claim_nums.lock().unwrap().insert(name, idx);
                        if idx == 1 {
                            s.created_1.notify_waiters();
                        } else if idx == 2 {
                            s.created_2.notify_waiters();
                        }
                        (axum::http::StatusCode::CREATED, Json(json!({})))
                    }
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-fifo/sandboxclaims/{name}",
            get({
                let s = state.clone();
                move |AxumPath(name): AxumPath<String>| {
                    let s = s.clone();
                    async move {
                        let idx = s
                            .claim_nums
                            .lock()
                            .unwrap()
                            .get(&name)
                            .copied()
                            .unwrap_or(0);
                        match idx {
                            1 => s.release_1.notified().await,
                            2 => s.release_2.notified().await,
                            _ => s.release_3.notified().await,
                        }
                        (
                            axum::http::StatusCode::NOT_FOUND,
                            Json(json!({ "message": format!("claim-{idx}-done") })),
                        )
                    }
                }
            })
            .delete(|| async { (axum::http::StatusCode::OK, Json(json!({}))) }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let default_runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{addr}"),
            namespace: "sumex-fifo".into(),
            warm_pool: "kata-pool".into(),
            bearer_token: "fifo-tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        registry.clone(),
    )
    .unwrap();
    assert_eq!(default_runner.max_concurrent_claims(), 2);

    let clamped_runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{addr}"),
            namespace: "sumex-fifo".into(),
            warm_pool: "kata-pool".into(),
            bearer_token: "fifo-tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        registry.clone(),
    )
    .unwrap()
    .with_max_concurrent_claims(0);
    assert_eq!(clamped_runner.max_concurrent_claims(), 1);

    let runner = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{addr}"),
                namespace: "sumex-fifo".into(),
                warm_pool: "kata-pool".into(),
                bearer_token: "fifo-tok".into(),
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
        .with_max_concurrent_claims(4),
    );
    assert_eq!(runner.max_concurrent_claims(), 4);

    let fifo_runner = Arc::new(clamped_runner);
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let step = mk_test_step("fifo", vec!["echo", "ok"]);

    let c1 = state.created_1.notified();
    tokio::pin!(c1);
    c1.as_mut().enable();
    let h1 = tokio::spawn({
        let r = Arc::clone(&fifo_runner);
        let w = ws.clone();
        let s = step.clone();
        async move { r.execute_step(&w, &s).await }
    });
    tokio::time::timeout(Duration::from_secs(2), c1)
        .await
        .expect("claim 1 created");

    let h2 = tokio::spawn({
        let r = Arc::clone(&fifo_runner);
        let w = ws.clone();
        let s = step.clone();
        async move { r.execute_step(&w, &s).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let h3 = tokio::spawn({
        let r = Arc::clone(&fifo_runner);
        let w = ws.clone();
        let s = step.clone();
        async move { r.execute_step(&w, &s).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        state.seq.load(Ordering::SeqCst),
        1,
        "tasks 2 and 3 must queue behind task 1"
    );

    let c2 = state.created_2.notified();
    tokio::pin!(c2);
    c2.as_mut().enable();
    state.release_1.notify_one();
    let err1 = tokio::time::timeout(Duration::from_secs(2), h1)
        .await
        .expect("task 1 finished")
        .unwrap()
        .unwrap_err();
    assert!(err1.to_string().contains("claim-1-done"));

    tokio::time::timeout(Duration::from_secs(2), c2)
        .await
        .expect("claim 2 created");
    state.release_2.notify_one();
    // Only task 2 should complete here; if task 3 bypassed task 2 in the queue,
    // task 2 would block on release_3 and this timeout would fail.
    let err2 = tokio::time::timeout(Duration::from_secs(2), h2)
        .await
        .expect("task 2 must acquire claim 2 ahead of task 3 (FIFO)")
        .unwrap()
        .unwrap_err();
    assert!(
        err2.to_string().contains("claim-2-done"),
        "expected task 2 to get claim-2-done, got: {err2}"
    );

    state.release_3.notify_one();
    let err3 = tokio::time::timeout(Duration::from_secs(2), h3)
        .await
        .expect("task 3 finished")
        .unwrap()
        .unwrap_err();
    assert!(
        err3.to_string().contains("claim-3-done"),
        "expected task 3 to get claim-3-done, got: {err3}"
    );
}

#[tokio::test]
async fn issue_339_pool_b_active_long_sibling_extends_wait_and_enforces_hard_cap() {
    struct TimedWorker {
        sleep_ms: Arc<std::sync::atomic::AtomicU64>,
        entered: Arc<Notify>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for TimedWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "timed-worker".into(),
                backend: "mock".into(),
                kernel_release: "test".into(),
                ready: true,
                max_slots: 1,
            }))
        }
        async fn execute_remote_step(
            &self,
            req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            let spec: StepSpec = serde_json::from_str(&req.into_inner().step_spec_json).unwrap();
            if spec.id.starts_with("long-") {
                self.entered.notify_one();
            }
            let ms = if spec.id.starts_with("long-") {
                self.sleep_ms.load(Ordering::Acquire)
            } else {
                0
            };
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: ms,
                vm_boot_ms: 0,
                runner_backend: "remote:local_isolated".into(),
                worker_id: "timed-worker".into(),
                ..Default::default()
            }))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    let sleep_ms = Arc::new(std::sync::atomic::AtomicU64::new(360));
    let entered = Arc::new(Notify::new());
    let w_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_port = w_l.local_addr().unwrap().port();
    let (sm, en) = (Arc::clone(&sleep_ms), Arc::clone(&entered));
    let w_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(TimedWorker {
                    sleep_ms: sm,
                    entered: en,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_l))
            .await;
    });
    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
            post(|| async { (axum::http::StatusCode::CREATED, Json(json!({}))) }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
            get(|| async {
                Json(json!({
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": "sb-339", "podIPs": ["127.0.0.1"] }
                    }
                }))
            })
            .delete(|| async { axum::http::StatusCode::OK }),
        );
    let k8s_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_l.local_addr().unwrap();
    let k8s_srv = tokio::spawn(async move {
        let _ = axum::serve(k8s_l, k8s_app).await;
    });

    let mk_runner = |queue_ms: u64, hard_cap_ms: u64| {
        Arc::new(
            K8sSandboxPoolRunner::new(
                K8sSandboxConfig {
                    api_url: format!("http://{k8s_addr}"),
                    namespace: "ci".into(),
                    warm_pool: "wp".into(),
                    bearer_token: "tok".into(),
                    token_file: None,
                    ca_cert_pem: None,
                    worker_port: w_port,
                    control_plane_advertise_url: "http://127.0.0.1:1".into(),
                    claim_timeout: Duration::from_secs(3),
                    worker_auth_token: None,
                },
                Arc::clone(&reg),
            )
            .unwrap()
            .with_max_concurrent_claims(1)
            .with_claim_queue_timeout(Duration::from_millis(queue_ms))
            .with_active_wait_hard_cap(Duration::from_millis(hard_cap_ms)),
        )
    };
    let mk_timed_step = |id: &str, timeout_ms: u64| {
        let mut s = mk_test_step(id, vec!["true"]);
        s.resources.timeout_ms = timeout_ms;
        s
    };
    let ctx = StepDispatchContext {
        run_id: Some("run-339-ext".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };

    // Case A: Active explicit long sibling (timeout_ms=120_000) keeps fast sibling alive
    // past both wait_timeout (150ms) and 2 * wait_timeout (300ms).
    let runner_a = mk_runner(150, 1500);
    let entered_a = entered.notified();
    tokio::pin!(entered_a);
    entered_a.as_mut().enable();
    let long_a = tokio::spawn({
        let r = Arc::clone(&runner_a);
        let d = dir.path().to_path_buf();
        let c = ctx.clone();
        async move {
            r.execute_step_with_context(&d, &mk_timed_step("long-shard", 120_000), &c)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(3), entered_a)
        .await
        .expect("long-shard must enter worker");
    let fast_a = runner_a
        .execute_step_with_context(dir.path(), &mk_timed_step("fast-unit", 10_000), &ctx)
        .await;
    assert!(fast_a.is_ok(), "fast-unit should succeed: {fast_a:?}");
    assert!(long_a.await.unwrap().is_ok());
    runner_a.release_run_lease("run-339-ext").await;
    runner_a.drain_claim_cleanups(Duration::from_secs(2)).await;

    // Case B: Hard cap still fails closed when an active long sibling outruns active_wait_hard_cap.
    sleep_ms.store(900, Ordering::Release);
    let runner_b = mk_runner(100, 260);
    let ctx_b = StepDispatchContext {
        run_id: Some("run-339-cap".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let entered_b = entered.notified();
    tokio::pin!(entered_b);
    entered_b.as_mut().enable();
    let long_b = tokio::spawn({
        let r = Arc::clone(&runner_b);
        let d = dir.path().to_path_buf();
        let c = ctx_b.clone();
        async move {
            r.execute_step_with_context(&d, &mk_timed_step("long-runaway", 120_000), &c)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(3), entered_b)
        .await
        .expect("long-runaway must enter worker");
    let t_cap = Instant::now();
    let cap_err = runner_b
        .execute_step_with_context(dir.path(), &mk_timed_step("fast-capped", 10_000), &ctx_b)
        .await
        .unwrap_err()
        .to_string();
    let cap_elapsed = t_cap.elapsed();
    assert!(
        cap_err.contains("timed out waiting 100ms for Pool B slot"),
        "unexpected cap error: {cap_err}"
    );
    assert!(
        cap_elapsed >= Duration::from_millis(220) && cap_elapsed < Duration::from_millis(700),
        "expected hard cap timeout near 260ms, got {cap_elapsed:?}"
    );
    assert!(long_b.await.unwrap().is_ok());

    // Case C: No active long sibling in run fails fast at wait_timeout (100ms), not hard cap (260ms).
    runner_b.release_run_lease("run-339-cap").await;
    runner_b.drain_claim_cleanups(Duration::from_secs(2)).await;
    let ctx_c = StepDispatchContext {
        run_id: Some("run-339-idle".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let held_claim = runner_b.acquire_new_active_claim(true).await.unwrap().0;
    let held_arc = Arc::new(held_claim);
    let held_permit = held_arc
        .dispatch_slots
        .as_ref()
        .unwrap()
        .clone()
        .try_acquire_owned()
        .unwrap();
    let idle_lease = Arc::new(RunSandboxLease {
        state: std::sync::Mutex::new(RunLeaseInner {
            active: vec![Arc::clone(&held_arc)],
            ..Default::default()
        }),
        notify: Notify::new(),
    });
    runner_b
        .run_leases
        .lock()
        .await
        .insert("run-339-idle".into(), idle_lease);
    let t_idle = Instant::now();
    let idle_err = runner_b
        .execute_step_with_context(dir.path(), &mk_timed_step("fast-stalled", 10_000), &ctx_c)
        .await
        .unwrap_err()
        .to_string();
    let idle_elapsed = t_idle.elapsed();
    assert!(
        idle_err.contains("timed out waiting 100ms for Pool B slot"),
        "unexpected idle error: {idle_err}"
    );
    assert!(
        idle_elapsed < Duration::from_millis(220),
        "idle wait without active long sibling should fail near 100ms, got {idle_elapsed:?}"
    );
    drop(held_permit);
    drop(held_arc);
    runner_b.release_run_lease("run-339-idle").await;
    runner_b.drain_claim_cleanups(Duration::from_secs(2)).await;
    w_srv.abort();
    k8s_srv.abort();
}

#[tokio::test]
async fn issue_339_pool_b_short_step_fast_lane_with_starvation_free_bypass_cap() {
    struct OrderWorker {
        order: Arc<Mutex<Vec<String>>>,
        holder_entered: Arc<Notify>,
        release_holder: Arc<Notify>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for OrderWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "order-worker".into(),
                backend: "mock".into(),
                kernel_release: "test".into(),
                ready: true,
                max_slots: 1,
            }))
        }
        async fn execute_remote_step(
            &self,
            req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            let spec: StepSpec = serde_json::from_str(&req.into_inner().step_spec_json).unwrap();
            self.order.lock().unwrap().push(spec.id.clone());
            if spec.id == "holder" {
                self.holder_entered.notify_one();
                self.release_holder.notified().await;
            }
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "remote:local_isolated".into(),
                worker_id: "order-worker".into(),
                ..Default::default()
            }))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    let order = Arc::new(Mutex::new(Vec::new()));
    let holder_entered = Arc::new(Notify::new());
    let release_holder = Arc::new(Notify::new());
    let w_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_port = w_l.local_addr().unwrap().port();
    let (ord, he, rh) = (
        Arc::clone(&order),
        Arc::clone(&holder_entered),
        Arc::clone(&release_holder),
    );
    let w_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(OrderWorker {
                    order: ord,
                    holder_entered: he,
                    release_holder: rh,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_l))
            .await;
    });
    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
            post(|| async { (axum::http::StatusCode::CREATED, Json(json!({}))) }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
            get(|| async {
                Json(json!({
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": "sb-order", "podIPs": ["127.0.0.1"] }
                    }
                }))
            })
            .delete(|| async { axum::http::StatusCode::OK }),
        );
    let k8s_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_l.local_addr().unwrap();
    let k8s_srv = tokio::spawn(async move {
        let _ = axum::serve(k8s_l, k8s_app).await;
    });

    let runner = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ci".into(),
                warm_pool: "wp".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: w_port,
                control_plane_advertise_url: "http://127.0.0.1:1".into(),
                claim_timeout: Duration::from_secs(3),
                worker_auth_token: None,
            },
            reg,
        )
        .unwrap()
        .with_max_concurrent_claims(1)
        .with_claim_queue_timeout(Duration::from_secs(3)),
    );
    let ctx = StepDispatchContext {
        run_id: Some("run-339-order".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let mk_timed_step = |id: &str, timeout_ms: u64| {
        let mut s = mk_test_step(id, vec!["true"]);
        s.resources.timeout_ms = timeout_ms;
        s
    };

    let entered = holder_entered.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();
    let h_holder = tokio::spawn({
        let r = Arc::clone(&runner);
        let d = dir.path().to_path_buf();
        let c = ctx.clone();
        async move {
            r.execute_step_with_context(&d, &mk_timed_step("holder", 60_000), &c)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(3), entered)
        .await
        .expect("holder must enter worker");

    let lease = runner
        .run_leases
        .lock()
        .await
        .get("run-339-order")
        .unwrap()
        .clone();
    let wait_q_len = |expected: usize| {
        let l = Arc::clone(&lease);
        async move {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if l.state.lock().unwrap().waiter_queue.len() == expected {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for waiter_queue len == {expected}"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };

    let mut handles = Vec::new();
    for (expected_len, id, timeout_ms) in [
        (1, "long-waiter", 120_000),
        (2, "short-1", 5_000),
        (3, "short-2", 6_000),
        (4, "short-3", 7_000),
    ] {
        let r = Arc::clone(&runner);
        let d = dir.path().to_path_buf();
        let c = ctx.clone();
        handles.push(tokio::spawn(async move {
            r.execute_step_with_context(&d, &mk_timed_step(id, timeout_ms), &c)
                .await
        }));
        wait_q_len(expected_len).await;
    }

    release_holder.notify_one();
    assert!(h_holder.await.unwrap().is_ok());
    for h in handles {
        assert!(h.await.unwrap().is_ok());
    }
    assert_eq!(
        *order.lock().unwrap(),
        vec!["holder", "short-1", "short-2", "long-waiter", "short-3"]
    );

    runner.release_run_lease("run-339-order").await;
    runner.drain_claim_cleanups(Duration::from_secs(2)).await;
    w_srv.abort();
    k8s_srv.abort();
}

#[tokio::test]
async fn issue_339_pool_b_new_short_arrival_and_multi_slot_wakeup() {
    struct TwoSlotWorker {
        both_entered: Arc<Notify>,
        entered_count: Arc<AtomicU32>,
        release: Arc<Notify>,
        order: Arc<Mutex<Vec<String>>>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for TwoSlotWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "two-slot".into(),
                backend: "mock".into(),
                kernel_release: "test".into(),
                ready: true,
                max_slots: 2,
            }))
        }
        async fn execute_remote_step(
            &self,
            req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            let spec: StepSpec = serde_json::from_str(&req.into_inner().step_spec_json).unwrap();
            self.order.lock().unwrap().push(spec.id.clone());
            if spec.id.starts_with("hold-")
                && self.entered_count.fetch_add(1, Ordering::AcqRel) == 1
            {
                self.both_entered.notify_one();
            }
            if spec.id.starts_with("hold-") {
                self.release.notified().await;
            }
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "remote:local_isolated".into(),
                worker_id: "two-slot".into(),
                ..Default::default()
            }))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    let both_entered = Arc::new(Notify::new());
    let entered_count = Arc::new(AtomicU32::new(0));
    let release = Arc::new(Notify::new());
    let order = Arc::new(Mutex::new(Vec::new()));
    let w_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_port = w_l.local_addr().unwrap().port();
    let (be, ec, rel, ord) = (
        Arc::clone(&both_entered),
        Arc::clone(&entered_count),
        Arc::clone(&release),
        Arc::clone(&order),
    );
    let w_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(TwoSlotWorker {
                    both_entered: be,
                    entered_count: ec,
                    release: rel,
                    order: ord,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_l))
            .await;
    });
    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
            post(|| async { (axum::http::StatusCode::CREATED, Json(json!({}))) }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
            get(|| async {
                Json(json!({
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": "sb-two", "podIPs": ["127.0.0.1"] }
                    }
                }))
            })
            .delete(|| async { axum::http::StatusCode::OK }),
        );
    let k8s_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_l.local_addr().unwrap();
    let k8s_srv = tokio::spawn(async move {
        let _ = axum::serve(k8s_l, k8s_app).await;
    });

    let runner = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "ci".into(),
                warm_pool: "wp".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: w_port,
                control_plane_advertise_url: "http://127.0.0.1:1".into(),
                claim_timeout: Duration::from_secs(3),
                worker_auth_token: None,
            },
            reg,
        )
        .unwrap()
        .with_max_concurrent_claims(1)
        .with_claim_queue_timeout(Duration::from_secs(3)),
    );
    let ctx = StepDispatchContext {
        run_id: Some("run-339-two".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let mk_timed_step = |id: &str, timeout_ms: u64| {
        let mut s = mk_test_step(id, vec!["true"]);
        s.resources.timeout_ms = timeout_ms;
        s
    };

    let both = both_entered.notified();
    tokio::pin!(both);
    both.as_mut().enable();
    let h1 = tokio::spawn({
        let r = Arc::clone(&runner);
        let d = dir.path().to_path_buf();
        let c = ctx.clone();
        async move {
            r.execute_step_with_context(&d, &mk_timed_step("hold-1", 60_000), &c)
                .await
        }
    });
    let h2 = tokio::spawn({
        let r = Arc::clone(&runner);
        let d = dir.path().to_path_buf();
        let c = ctx.clone();
        async move {
            r.execute_step_with_context(&d, &mk_timed_step("hold-2", 60_000), &c)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(3), both)
        .await
        .expect("both hold steps must enter worker");

    let lease = runner
        .run_leases
        .lock()
        .await
        .get("run-339-two")
        .unwrap()
        .clone();
    let wait_q_len = |expected: usize| {
        let l = Arc::clone(&lease);
        async move {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if l.state.lock().unwrap().waiter_queue.len() == expected {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for waiter_queue len == {expected}"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };

    let q_long = tokio::spawn({
        let r = Arc::clone(&runner);
        let d = dir.path().to_path_buf();
        let c = ctx.clone();
        async move {
            r.execute_step_with_context(&d, &mk_timed_step("long-q", 120_000), &c)
                .await
        }
    });
    wait_q_len(1).await;
    let q_short = tokio::spawn({
        let r = Arc::clone(&runner);
        let d = dir.path().to_path_buf();
        let c = ctx.clone();
        async move {
            r.execute_step_with_context(&d, &mk_timed_step("short-q", 5_000), &c)
                .await
        }
    });
    wait_q_len(2).await;

    release.notify_waiters();
    tokio::time::timeout(Duration::from_secs(1), async {
        assert!(h1.await.unwrap().is_ok());
        assert!(h2.await.unwrap().is_ok());
        assert!(q_short.await.unwrap().is_ok());
        assert!(q_long.await.unwrap().is_ok());
    })
    .await
    .expect("both queued steps must complete quickly after both slots open");

    // Arriving short step when a long waiter is already queued in a lease with a free slot
    // must enqueue, claim cleanly, wake the queued long waiter, and never deadlock.
    {
        let mut inner = lease.state.lock().unwrap();
        let next_ticket = inner.next_waiter_ticket;
        inner.next_waiter_ticket = next_ticket.saturating_add(1);
        inner
            .waiter_queue
            .push_back(super::super::k8s_lease_fairness::LeaseWaiter::new(
                next_ticket,
                120_000,
            ));
    }
    let wake_after_arrival = lease.notify.notified();
    tokio::pin!(wake_after_arrival);
    wake_after_arrival.as_mut().enable();
    let arrived = tokio::time::timeout(
        Duration::from_millis(500),
        runner.execute_step_with_context(dir.path(), &mk_timed_step("short-arriver", 5_000), &ctx),
    )
    .await
    .expect(
        "short-arriver must acquire free slot immediately without waiting for claim_queue_timeout",
    );
    assert!(arrived.is_ok(), "short-arriver failed: {arrived:?}");
    tokio::time::timeout(Duration::from_millis(500), wake_after_arrival)
        .await
        .expect("short-arriver must notify remaining queued waiter");
    assert_eq!(lease.state.lock().unwrap().waiter_queue.len(), 1);
    lease.state.lock().unwrap().waiter_queue.clear();

    // Uncontended arrival on an empty waiter_queue must not allocate a waiter ticket.
    let tickets_before = lease.state.lock().unwrap().next_waiter_ticket;
    let uncontended = runner
        .execute_step_with_context(dir.path(), &mk_timed_step("fast-uncontended", 5_000), &ctx)
        .await;
    assert!(
        uncontended.is_ok(),
        "fast-uncontended failed: {uncontended:?}"
    );
    assert_eq!(
        lease.state.lock().unwrap().next_waiter_ticket,
        tickets_before,
        "empty waiter_queue must not enqueue a waiter ticket"
    );

    runner.release_run_lease("run-339-two").await;
    runner.drain_claim_cleanups(Duration::from_secs(2)).await;
    w_srv.abort();
    k8s_srv.abort();
}
