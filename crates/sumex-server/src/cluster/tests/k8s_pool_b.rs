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
