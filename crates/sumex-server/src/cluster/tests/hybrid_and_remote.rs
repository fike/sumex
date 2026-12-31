// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn hybrid_runner_uses_local_fast_path_spills_over_to_pool_a_and_isolates_high_risk() {
    let srv_dir = tempfile::tempdir().unwrap();
    let w_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("file.txt"), "hybrid-data\n").unwrap();

    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    // Start Control Plane WorkerRegistryServiceServer
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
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

    // Start one live Pool A worker
    let w_l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "remote-w1".into(),
        Arc::new(LocalIsolatedRunner),
        w_l1,
        2,
    ));
    let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
    let w_grpc = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc);
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
        let _ = Server::builder()
            .add_service(w_grpc)
            .serve_with_incoming(incoming)
            .await;
    });
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "remote-w1".into(),
        endpoint: w_ep,
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 4,
        capacity_memory_mb: 4096,
        boot_nonce: String::new(),
    });

    let remote_pool_a: Arc<dyn SandboxRunner> = Arc::new(
        RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url)
            .with_no_worker_timeout(Duration::from_secs(2))
            .with_queue_timeout(Duration::from_secs(5)),
    );
    let hybrid = HybridSpilloverRunner::new(
        Arc::new(LocalIsolatedRunner),
        remote_pool_a,
        Some(Arc::new(PoolBMockRunner)),
        registry.clone(),
        HybridSpilloverConfig {
            local_slots: 2,
            local_vcpus: 4,
            pool: "warm".into(),
            queue_for_autoscaler: false,
        },
    );
    assert_eq!(hybrid.backend_name(), "hybrid_local_spillover");

    let low_ctx = StepDispatchContext {
        repo_id: "org/hybrid-repo".into(),
        risk_level: "LOW".into(),
        ..StepDispatchContext::default()
    };

    // 1. Idle host takes Tier-0 local fast-path with zero network transfer
    let idle_out = hybrid
        .execute_step(
            ws_dir.path(),
            &mk_test_step("idle", vec!["cat", "file.txt"]),
        )
        .await
        .unwrap();
    assert_eq!(idle_out.runner_backend, "local_isolated");
    assert!(idle_out.worker_id.is_none());
    assert_eq!(idle_out.stdout, b"hybrid-data\n");

    // 2. Two concurrent 4-vCPU steps saturate local_vcpus=4 -> second spills immediately to Pool A
    let mut heavy_a = mk_test_step("heavy-a", vec!["sh", "-c", "sleep 0.18 && cat file.txt"]);
    heavy_a.resources.vcpus = 4;
    let mut heavy_b = mk_test_step("heavy-b", vec!["sh", "-c", "sleep 0.18 && cat file.txt"]);
    heavy_b.resources.vcpus = 4;
    let (out_a, out_b) = tokio::join!(
        hybrid.execute_step_with_context(ws_dir.path(), &heavy_a, &low_ctx),
        hybrid.execute_step_with_context(ws_dir.path(), &heavy_b, &low_ctx),
    );
    let out_a = out_a.unwrap();
    let out_b = out_b.unwrap();
    assert_eq!(out_a.exit_code, 0);
    assert_eq!(out_b.exit_code, 0);
    let worker_ids = [out_a.worker_id.as_deref(), out_b.worker_id.as_deref()];
    assert!(
        worker_ids.contains(&None),
        "expected one local fast-path step"
    );
    assert!(
        worker_ids.contains(&Some("remote-w1")),
        "expected second heavy step to spill over to remote Pool A worker"
    );

    // 3. High-risk and Release steps always route to Zero-Trust Pool B even when local is idle
    let high_ctx = StepDispatchContext {
        repo_id: "org/hybrid-repo".into(),
        risk_level: "HIGH".into(),
        ..StepDispatchContext::default()
    };
    let high_out = hybrid
        .execute_step_with_context(
            ws_dir.path(),
            &mk_test_step("high", vec!["echo", "risk"]),
            &high_ctx,
        )
        .await
        .unwrap();
    assert_eq!(high_out.runner_backend, "mock_pool_b_kata");
    assert_eq!(high_out.worker_id.as_deref(), Some("kata-mock"));

    let mut release_step = mk_test_step("rel", vec!["echo", "release"]);
    release_step.stage = Stage::Release;
    let rel_out = hybrid
        .execute_step_with_context(ws_dir.path(), &release_step, &low_ctx)
        .await
        .unwrap();
    assert_eq!(rel_out.runner_backend, "mock_pool_b_kata");

    // 4. With 0 remote workers and queue_for_autoscaler=false, overflowing steps queue cleanly locally
    assert!(registry.deregister_worker("remote-w1"));
    assert_eq!(registry.active_worker_count("warm"), 0);
    let mut q_a = mk_test_step("qa", vec!["sh", "-c", "sleep 0.05 && printf ok-a"]);
    q_a.resources.vcpus = 4;
    let mut q_b = mk_test_step("qb", vec!["sh", "-c", "sleep 0.05 && printf ok-b"]);
    q_b.resources.vcpus = 4;
    let (qa_out, qb_out) = tokio::join!(
        hybrid.execute_step_with_context(ws_dir.path(), &q_a, &low_ctx),
        hybrid.execute_step_with_context(ws_dir.path(), &q_b, &low_ctx),
    );
    let qa_out = qa_out.unwrap();
    let qb_out = qb_out.unwrap();
    assert_eq!(qa_out.worker_id, None);
    assert_eq!(qb_out.worker_id, None);
    assert_eq!(qa_out.stdout, b"ok-a");
    assert_eq!(qb_out.stdout, b"ok-b");
}

#[cfg(unix)]
#[tokio::test]
async fn remote_worker_preserves_confined_relative_symlinks_and_rejects_escapes() {
    let cas_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(cas_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp_listener.local_addr().unwrap();
    let cp_url = format!("http://{cp_addr}");
    let reg_svc = WorkerRegistryGrpcService::new(registry.clone());
    tokio::spawn(async move {
        Server::builder()
            .add_service(
                pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(cp_listener))
            .await
            .unwrap();
    });

    let w_dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = WorkerNodeServiceImpl::new(
        "symlink-worker".into(),
        Arc::new(LocalIsolatedRunner),
        l1,
        4,
    );
    let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_addr = w_listener.local_addr().unwrap();
    let w_ep = format!("http://{w_addr}");
    tokio::spawn(async move {
        Server::builder()
            .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(w_svc))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_listener))
            .await
            .unwrap();
    });
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "symlink-worker".into(),
        endpoint: w_ep.clone(),
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 4,
        capacity_vcpus: 4,
        capacity_memory_mb: 2048,
        boot_nonce: String::new(),
    });

    // 1. Positive E2E: directory symlink `.claude/skills -> ../.agents/skills` and file symlink
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ws_dir.path().join(".agents/skills/demo")).unwrap();
    std::fs::create_dir_all(ws_dir.path().join(".claude")).unwrap();
    std::fs::write(
        ws_dir.path().join(".agents/skills/demo/SKILL.md"),
        "name: demo-skill\n",
    )
    .unwrap();
    std::fs::write(ws_dir.path().join("README.md"), "hello-sym\n").unwrap();
    std::os::unix::fs::symlink("../.agents/skills", ws_dir.path().join(".claude/skills")).unwrap();
    std::os::unix::fs::symlink("README.md", ws_dir.path().join("GUIDE.md")).unwrap();

    let index = WorkspaceFileIndex::scan(ws_dir.path()).unwrap();
    let ctx = StepDispatchContext {
        repo_id: "org/uirapia".into(),
        risk_level: "LOW".into(),
        file_hashes: index.files_arc(),
        symlinks: index.symlinks_arc(),
        ..StepDispatchContext::default()
    };

    let mut runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url);
    runner.wait_timeout = Duration::from_millis(20);
    runner.max_dispatch_attempts = 1;
    let step = mk_test_step(
        "verify-links",
        vec![
            "sh",
            "-c",
            "test -L .claude/skills && printf '%s|%s\\n' \"$(readlink .claude/skills)\" \"$(cat .claude/skills/demo/SKILL.md)\" && test -L GUIDE.md && cat GUIDE.md",
        ],
    );
    let out = runner
        .execute_step_with_context(ws_dir.path(), &step, &ctx)
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout, "../.agents/skills|name: demo-skill\nhello-sym\n");

    // 2. Negative RPC: worker rejects escaping and absolute symlink entries before execution
    let mut client = pb::worker_node_service_client::WorkerNodeServiceClient::connect(w_ep)
        .await
        .unwrap();
    let bad_step_json =
        serde_json::to_string(&mk_test_step("noop", vec!["echo", "should-not-run"])).unwrap();
    for bad_target in ["../../etc/passwd", "/etc/passwd"] {
        let err = client
            .execute_remote_step(pb::ExecuteRemoteStepRequest {
                run_id: "bad-run".into(),
                workspace_token: "bad-ws".into(),
                control_plane_endpoint: String::new(),
                files: vec![pb::WorkspaceFileEntry {
                    path: ".claude/skills".into(),
                    sha256: String::new(),
                    mode: SYMLINK_UNIX_MODE,
                    symlink_target: bad_target.into(),
                }],
                step_spec_json: bad_step_json.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // Also test fallback scan (`StepDispatchContext::default()`), nested symlink ancestor rejection, and duplicate path rejection
    let fallback_out = runner
        .execute_step(
            ws_dir.path(),
            &mk_test_step(
                "verify-fallback",
                vec!["sh", "-c", "readlink .claude/skills"],
            ),
        )
        .await
        .unwrap();
    assert_eq!(fallback_out.exit_code, 0);
    assert_eq!(fallback_out.stdout, b"../.agents/skills\n");

    let nested_err = client
        .execute_remote_step(pb::ExecuteRemoteStepRequest {
            run_id: "bad-nested".into(),
            workspace_token: "bad-nested".into(),
            control_plane_endpoint: String::new(),
            files: vec![
                pb::WorkspaceFileEntry {
                    path: "linkdir".into(),
                    sha256: String::new(),
                    mode: SYMLINK_UNIX_MODE,
                    symlink_target: ".".into(),
                },
                pb::WorkspaceFileEntry {
                    path: "linkdir/sub".into(),
                    sha256: String::new(),
                    mode: SYMLINK_UNIX_MODE,
                    symlink_target: "file.txt".into(),
                },
            ],
            step_spec_json: bad_step_json.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(nested_err.code(), tonic::Code::InvalidArgument);

    let dup_err = client
        .execute_remote_step(pb::ExecuteRemoteStepRequest {
            run_id: "bad-dup".into(),
            workspace_token: "bad-dup".into(),
            control_plane_endpoint: String::new(),
            files: vec![
                pb::WorkspaceFileEntry {
                    path: "dup".into(),
                    sha256: String::new(),
                    mode: SYMLINK_UNIX_MODE,
                    symlink_target: "README.md".into(),
                },
                pb::WorkspaceFileEntry {
                    path: "./dup".into(),
                    sha256: String::new(),
                    mode: SYMLINK_UNIX_MODE,
                    symlink_target: "GUIDE.md".into(),
                },
            ],
            step_spec_json: bad_step_json,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(dup_err.code(), tonic::Code::InvalidArgument);

    // 3. Chained symlink escapes and loops must be rejected before materialization.
    for bad_chain in [
        vec![("a/b/root", "../.."), ("a/b/esc", "root/..")],
        vec![("a/b/d1", ".."), ("a/b/d2", "d1/.."), ("a/b/d3", "d2/..")],
        vec![("loop_a", "loop_b"), ("loop_b", "loop_a")],
    ] {
        let entries = bad_chain
            .into_iter()
            .map(|(path, target)| pb::WorkspaceFileEntry {
                path: path.into(),
                sha256: String::new(),
                mode: SYMLINK_UNIX_MODE,
                symlink_target: target.into(),
            })
            .collect();
        let err = client
            .execute_remote_step(pb::ExecuteRemoteStepRequest {
                run_id: "bad-chain".into(),
                workspace_token: "bad-chain".into(),
                control_plane_endpoint: String::new(),
                files: entries,
                step_spec_json: serde_json::to_string(&mk_test_step("noop", vec!["echo", "no"]))
                    .unwrap(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // Depth 40 symlink chain is allowed; depth 41 is rejected.
    let mut chain_40 = HashMap::new();
    for i in 0..39 {
        chain_40.insert(
            PathBuf::from(format!("s{i}")),
            PathBuf::from(format!("s{}", i + 1)),
        );
    }
    chain_40.insert(PathBuf::from("s39"), PathBuf::from("README.md"));
    assert!(validate_workspace_symlink_graph(&chain_40).is_ok());

    let mut chain_41 = chain_40;
    chain_41.insert(PathBuf::from("s39"), PathBuf::from("s40"));
    chain_41.insert(PathBuf::from("s40"), PathBuf::from("README.md"));
    assert!(validate_workspace_symlink_graph(&chain_41).is_err());

    // Confined chained symlink (`a/b/root -> ../..` + `a/b/ok -> root/README.md`) is allowed.
    let mut ok_chain = HashMap::new();
    ok_chain.insert(PathBuf::from("a/b/root"), PathBuf::from("../.."));
    ok_chain.insert(PathBuf::from("a/b/ok"), PathBuf::from("root/README.md"));
    assert!(validate_workspace_symlink_graph(&ok_chain).is_ok());
}

#[tokio::test]
async fn grpc_worker_services_enforce_bearer_auth_and_dispatch_end_to_end() {
    let srv_dir = tempfile::tempdir().unwrap();
    let w_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("src.txt"), "auth-payload\n").unwrap();

    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let token = "cluster-auth-token";

    // Start authenticated WorkerRegistryGrpcService
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
    let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
        WorkerRegistryGrpcService::new(registry.clone())
            .with_auth_token(Some(token.into()))
            .with_fetch_only_auth_token(Some("kata-fetch-only-token".into())),
    );
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
        let _ = Server::builder()
            .add_service(reg_svc)
            .serve_with_incoming(incoming)
            .await;
    });

    // Start authenticated WorkerNodeServiceImpl
    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(
        WorkerNodeServiceImpl::new("auth-w1".into(), Arc::new(LocalIsolatedRunner), l1, 2)
            .with_auth_token(Some(token.into())),
    );
    let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
    let w_grpc = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc.clone());
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
        let _ = Server::builder()
            .add_service(w_grpc)
            .serve_with_incoming(incoming)
            .await;
    });

    // Unauthenticated and wrong-token calls to WorkerRegistryGrpcService must fail with Unauthenticated
    let mut reg_client =
        pb::worker_registry_service_client::WorkerRegistryServiceClient::connect(cp_url.clone())
            .await
            .unwrap();
    let reg_req = pb::RegisterWorkerRequest {
        worker_id: "auth-w1".into(),
        endpoint: w_ep.clone(),
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: String::new(),
    };
    assert_eq!(
        reg_client
            .register_worker(reg_req.clone())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert_eq!(
        reg_client
            .register_worker(with_bearer_auth(reg_req.clone(), Some("wrong-token")).unwrap())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    let hb_req = pb::HeartbeatRequest {
        worker_id: "auth-w1".into(),
        active_slots: 0,
        l1_cached_blobs: 0,
        pressure: None,
    };
    assert_eq!(
        reg_client
            .heartbeat(hb_req.clone())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    let dereg_req = pb::DeregisterWorkerRequest {
        worker_id: "auth-w1".into(),
    };
    assert_eq!(
        reg_client
            .deregister_worker(dereg_req.clone())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    // Fetch-only Pool B token must be rejected on RegisterWorker, Heartbeat, and DeregisterWorker.
    assert_eq!(
        reg_client
            .register_worker(
                with_bearer_auth(reg_req.clone(), Some("kata-fetch-only-token")).unwrap(),
            )
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert_eq!(
        reg_client
            .heartbeat(with_bearer_auth(hb_req.clone(), Some("kata-fetch-only-token")).unwrap())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert_eq!(
        reg_client
            .deregister_worker(
                with_bearer_auth(dereg_req.clone(), Some("kata-fetch-only-token")).unwrap(),
            )
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    // Fetch-only Pool B token must succeed on FetchBlobs.
    let fetch_ok = reg_client
        .fetch_blobs(
            with_bearer_auth(
                pb::FetchBlobsRequest {
                    workspace_token: "unknown-token".into(),
                    sha256_digests: vec![],
                },
                Some("kata-fetch-only-token"),
            )
            .unwrap(),
        )
        .await;
    assert!(
        fetch_ok.is_ok() || fetch_ok.unwrap_err().code() != tonic::Code::Unauthenticated,
        "fetch-only token must pass auth check on FetchBlobs"
    );
    let fetch_req = pb::FetchBlobsRequest {
        workspace_token: "ws".into(),
        sha256_digests: vec![],
    };
    assert_eq!(
        reg_client.fetch_blobs(fetch_req).await.unwrap_err().code(),
        tonic::Code::Unauthenticated
    );

    // Authenticated registration & heartbeat succeed
    assert!(
        reg_client
            .register_worker(with_bearer_auth(reg_req, Some(token)).unwrap())
            .await
            .unwrap()
            .into_inner()
            .accepted
    );
    assert!(
        reg_client
            .heartbeat(with_bearer_auth(hb_req, Some(token)).unwrap())
            .await
            .unwrap()
            .into_inner()
            .ok
    );

    // Unauthenticated calls to WorkerNodeServiceImpl must fail with Unauthenticated
    let mut node_client = pb::worker_node_service_client::WorkerNodeServiceClient::connect(w_ep)
        .await
        .unwrap();
    assert_eq!(
        node_client
            .ping(pb::WorkerPingRequest {})
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert_eq!(
        node_client
            .ping(with_bearer_auth(pb::WorkerPingRequest {}, Some("wrong")).unwrap())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    let step_json = serde_json::to_string(&mk_test_step("ok", vec!["cat", "src.txt"])).unwrap();
    assert_eq!(
        node_client
            .execute_remote_step(pb::ExecuteRemoteStepRequest {
                run_id: "r1".into(),
                workspace_token: "ws1".into(),
                control_plane_endpoint: cp_url.clone(),
                files: vec![],
                step_spec_json: step_json,
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );

    // Authenticated ping succeeds
    assert!(
        node_client
            .ping(with_bearer_auth(pb::WorkerPingRequest {}, Some(token)).unwrap())
            .await
            .unwrap()
            .into_inner()
            .ready
    );

    // RemoteWorkerPoolRunner without token fails with Unauthenticated; with token succeeds including FetchBlobs
    let unauth_runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url.clone())
        .with_no_worker_timeout(Duration::from_secs(2))
        .with_queue_timeout(Duration::from_secs(5));
    let err = unauth_runner
        .execute_step(
            ws_dir.path(),
            &mk_test_step("unauth", vec!["cat", "src.txt"]),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("invalid or missing bearer token"),
        "unexpected error: {err}"
    );

    let auth_runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url.clone())
        .with_auth_token(Some(token.into()))
        .with_no_worker_timeout(Duration::from_secs(2))
        .with_queue_timeout(Duration::from_secs(5));
    let out = auth_runner
        .execute_step(
            ws_dir.path(),
            &mk_test_step("auth-ok", vec!["cat", "src.txt"]),
        )
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"auth-payload\n");
    assert_eq!(out.blobs_fetched, 1);

    // Authenticated graceful_drain deregisters from registry
    assert!(
        w_svc
            .graceful_drain(Some(&cp_url), Duration::from_secs(2))
            .await
    );
    assert_eq!(registry.active_worker_count("warm"), 0);
}

pub(in crate::cluster) async fn wait_for_queued_steps(registry: &WorkerRegistry, expected: u64) {
    for _ in 0..100 {
        if registry.snapshot().queued_steps == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!(
        "timed out waiting for queued_steps == {expected} (got {})",
        registry.snapshot().queued_steps
    );
}

pub(in crate::cluster) fn register_test_worker(
    registry: &WorkerRegistry,
    worker_id: &str,
    pool: &str,
    max_slots: u32,
    capacity_vcpus: u32,
) {
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: worker_id.into(),
        endpoint: format!("http://127.0.0.1:5200{worker_id}"),
        pool: pool.into(),
        backend: "local_isolated".into(),
        max_slots,
        capacity_vcpus,
        capacity_memory_mb: capacity_vcpus.saturating_mul(1024),
        boot_nonce: String::new(),
    });
}

#[tokio::test]
async fn remote_worker_pool_runner_queues_fifo_beyond_wait_timeout() {
    let cas_dir = tempfile::tempdir().unwrap();
    let w_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("in.txt"), "ok\n").unwrap();

    let cas = CasStore::open(cas_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
    let reg_svc = WorkerRegistryGrpcService::new(registry.clone());
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(reg_listener))
            .await;
    });

    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "worker-fifo-1".into(),
        Arc::new(LocalIsolatedRunner),
        l1,
        1,
    ));
    let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_listener))
            .await;
    });

    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "worker-fifo-1".into(),
        endpoint: w_ep,
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 1024,
        boot_nonce: String::new(),
    });

    let mut runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url);
    runner.wait_timeout = Duration::from_millis(50);
    runner.queue_timeout = Duration::from_secs(5);
    let runner = Arc::new(runner);

    let ctx = StepDispatchContext {
        repo_id: "org/fifo-runner".into(),
        risk_level: "LOW".into(),
        ..StepDispatchContext::default()
    };

    let mut handles = Vec::new();
    for idx in 1..=3usize {
        let r = runner.clone();
        let ws = ws_dir.path().to_path_buf();
        let c = ctx.clone();
        let step = mk_test_step(
            &format!("fifo-{idx}"),
            vec!["sh", "-c", &format!("sleep 0.08 && printf step-{idx}")],
        );
        handles.push(tokio::spawn(async move {
            r.execute_step_with_context(&ws, &step, &c).await
        }));
        if idx == 1 {
            for _ in 0..100 {
                if registry.snapshot().in_flight_slots == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            assert_eq!(registry.snapshot().in_flight_slots, 1);
        } else {
            wait_for_queued_steps(&registry, (idx - 1) as u64).await;
        }
    }

    for (idx, h) in handles.into_iter().enumerate() {
        let out = h.await.unwrap().unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, format!("step-{}", idx + 1).into_bytes());
    }
    assert_eq!(registry.snapshot().queued_steps, 0);
}

#[tokio::test]
async fn remote_worker_pool_runner_defaults_and_cumulative_queue_timeout_across_retries() {
    let cas_dir = tempfile::tempdir().unwrap();
    let w1_dir = tempfile::tempdir().unwrap();
    let w2_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("in.txt"), "ok\n").unwrap();

    let cas = CasStore::open(cas_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let defaults_runner =
        RemoteWorkerPoolRunner::new(registry.clone(), "warm", "http://127.0.0.1:50051");
    assert_eq!(
        defaults_runner.wait_timeout,
        Duration::from_secs(DEFAULT_CLUSTER_NO_WORKER_TIMEOUT_SECS)
    );
    assert_eq!(
        defaults_runner.queue_timeout,
        Duration::from_secs(DEFAULT_CLUSTER_QUEUE_TIMEOUT_SECS)
    );

    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
    let reg_svc = WorkerRegistryGrpcService::new(registry.clone());
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(reg_listener))
            .await;
    });

    let spawn_w = |wid: &str, dir: &Path| {
        let wid = wid.to_string();
        let dir = dir.to_path_buf();
        async move {
            let l1 = Arc::new(L1CasStore::open(&dir).unwrap());
            let svc = Arc::new(WorkerNodeServiceImpl::new(
                wid.clone(),
                Arc::new(LocalIsolatedRunner),
                l1,
                1,
            ));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ep = format!("http://{}", listener.local_addr().unwrap());
            let svc_srv = svc.clone();
            tokio::spawn(async move {
                let _ = Server::builder()
                    .add_service(
                        pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(svc_srv),
                    )
                    .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                    .await;
            });
            (wid, ep, svc)
        }
    };

    let (w1_id, w1_ep, w1_svc) = spawn_w("w-drain", w1_dir.path()).await;
    let (w2_id, w2_ep, _w2_svc) = spawn_w("w-busy", w2_dir.path()).await;

    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w1_id,
        endpoint: w1_ep,
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: String::new(),
    });
    let holder_1 = registry
        .acquire_worker_slot("warm", "org/retry-budget", Duration::from_secs(1))
        .await
        .unwrap();

    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w2_id,
        endpoint: w2_ep,
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: String::new(),
    });
    let holder_2 = registry
        .acquire_worker_slot("warm", "org/retry-budget", Duration::from_secs(1))
        .await
        .unwrap();

    w1_svc.start_drain();

    let runner = Arc::new(
        RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url)
            .with_no_worker_timeout(Duration::from_secs(5))
            .with_queue_timeout(Duration::from_millis(1200)),
    );
    assert_eq!(runner.wait_timeout, Duration::from_secs(5));
    assert_eq!(runner.queue_timeout, Duration::from_millis(1200));

    let step = mk_test_step("retry-budget-step", vec!["cat", "in.txt"]);
    let ws = ws_dir.path().to_path_buf();
    let runner_task = runner.clone();
    let started_at = Instant::now();
    let exec_handle = tokio::spawn(async move { runner_task.execute_step(&ws, &step).await });
    wait_for_queued_steps(&registry, 1).await;

    // Burn 700ms of the 1200ms cumulative queue budget before waking attempt 1 on draining w1.
    tokio::time::sleep(Duration::from_millis(700)).await;
    drop(holder_1);

    // Attempt 2 must only receive the ~500ms remaining budget, not a fresh 1200ms wait.
    let err = tokio::time::timeout(Duration::from_millis(1750), exec_handle)
        .await
        .expect("cumulative queue budget must expire before a second full 1200ms wait")
        .unwrap()
        .expect_err("expected cumulative queue timeout error");
    let total_elapsed = started_at.elapsed();
    let msg = err.to_string();
    assert!(
        total_elapsed < Duration::from_millis(1750),
        "expected total wait near 1200ms, took {:?}",
        total_elapsed
    );
    assert!(
        msg.contains("step queued in pool 'warm' timed out after 1200ms"),
        "unexpected cumulative retry timeout message: {msg}"
    );

    drop(holder_2);
    assert_eq!(registry.snapshot().queued_steps, 0);
}

#[test]
fn format_http_endpoint_and_socket_addr_bracket_ipv6_consistently() {
    assert_eq!(
        format_http_endpoint("10.42.0.12", 50052),
        "http://10.42.0.12:50052"
    );
    assert_eq!(
        format_http_endpoint("fd00::12", 50052),
        "http://[fd00::12]:50052"
    );
    assert_eq!(
        format_http_endpoint("[fd00::12]", 50052),
        "http://[fd00::12]:50052"
    );
    assert_eq!(
        format_http_endpoint("fe80::1%eth0", 50052),
        "http://[fe80::1%eth0]:50052"
    );
    assert_eq!(
        format_http_endpoint("worker-0.sumex.svc", 50052),
        "http://worker-0.sumex.svc:50052"
    );
    assert_eq!(
        socket_addr_to_http_endpoint("0.0.0.0:50051".parse().unwrap()),
        "http://127.0.0.1:50051"
    );
    assert_eq!(
        socket_addr_to_http_endpoint("[::]:50051".parse().unwrap()),
        "http://[::1]:50051"
    );
    assert_eq!(
        socket_addr_to_http_endpoint("[2001:db8::5]:50051".parse().unwrap()),
        "http://[2001:db8::5]:50051"
    );
}

#[tokio::test]
async fn grpc_execute_remote_step_enforces_bounded_rpc_timeout() {
    let srv_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(HungWorkerNodeService),
            )
            .serve_with_incoming(incoming)
            .await;
    });

    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "hung-w1".into(),
        endpoint: w_ep,
        pool: "warm".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: String::new(),
    });

    let mut runner =
        RemoteWorkerPoolRunner::new(registry.clone(), "warm", "http://127.0.0.1:50051");
    runner.rpc_timeout_overhead = Duration::from_millis(40);
    let mut step = mk_test_step("hung-step", vec!["echo", "hi"]);
    step.resources.timeout_ms = 60;

    let res = tokio::time::timeout(
        Duration::from_secs(5),
        runner.execute_step(ws_dir.path(), &step),
    )
    .await;
    assert!(
        res.is_ok(),
        "execute_step hung past 5s without gRPC timeout"
    );
    assert!(res.unwrap().is_err());

    // Also verify K8sSandboxPoolRunner enforces bounded execute RPC timeout on hung ephemeral pod.
    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            post(|| async { Json(json!({ "metadata": { "name": "hung-c" } })) }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            get(move || async move {
                Json(json!({
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": "hung-pod", "podIPs": ["127.0.0.1"] }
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
    let w_port = runner.registry.snapshot().workers[0]
        .endpoint
        .rsplit(':')
        .next()
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let k8s = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k8s_addr}"),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: w_port,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(2),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap()
    .with_rpc_timeout_overhead(Duration::from_millis(40));
    let k8s_res = tokio::time::timeout(
        Duration::from_secs(5),
        k8s.execute_step(ws_dir.path(), &step),
    )
    .await;
    assert!(
        k8s_res.is_ok(),
        "K8sSandboxPoolRunner hung past 5s without gRPC timeout"
    );
    assert!(k8s_res.unwrap().is_err());

    // Verify execute timeout clamping against extreme step timeout values.
    assert_eq!(
        compute_execute_rpc_timeout(0, Duration::from_millis(40)),
        Duration::from_millis(50)
    );
    assert_eq!(
        compute_execute_rpc_timeout(60_000, DEFAULT_EXECUTE_RPC_OVERHEAD),
        Duration::from_secs(150)
    );
    assert_eq!(
        compute_execute_rpc_timeout(u64::MAX, DEFAULT_EXECUTE_RPC_OVERHEAD),
        MAX_EXECUTE_RPC_TIMEOUT
    );
}

#[tokio::test]
async fn fetch_blobs_budgets_responses_below_max_grpc_message_bytes_end_to_end() {
    let srv_dir = tempfile::tempdir().unwrap();
    let w_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();

    // 6 distinct 12 MiB files = 72 MiB total (> MAX_GRPC_MESSAGE_BYTES = 64 MiB).
    for idx in 0..6u8 {
        let mut data = vec![b'a' + idx; 12 * 1024 * 1024];
        data[0] = idx;
        std::fs::write(ws_dir.path().join(format!("blob_{idx}.bin")), data).unwrap();
    }

    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
    let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
        WorkerRegistryGrpcService::new(registry.clone()),
    )
    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
        let _ = Server::builder()
            .add_service(reg_svc)
            .serve_with_incoming(incoming)
            .await;
    });

    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "big-fetch-w1".into(),
        Arc::new(LocalIsolatedRunner),
        l1,
        1,
    ));
    let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
    let w_grpc = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
        let _ = Server::builder()
            .add_service(w_grpc)
            .serve_with_incoming(incoming)
            .await;
    });

    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "big-fetch-w1".into(),
        endpoint: w_ep,
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 1024,
        boot_nonce: String::new(),
    });

    let runner = RemoteWorkerPoolRunner::new(registry, "warm", cp_url)
        .with_no_worker_timeout(Duration::from_secs(2))
        .with_queue_timeout(Duration::from_secs(5));
    let step = mk_test_step(
        "check-72mib",
        vec!["sh", "-c", "wc -c blob_0.bin blob_5.bin"],
    );
    let out = runner.execute_step(ws_dir.path(), &step).await.unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.blobs_fetched, 6);
}

#[tokio::test]
async fn execute_remote_step_acquires_slot_before_materializing_in_data_dir_and_masks_mode() {
    let w_dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let file1_bytes = b"#!/bin/sh\necho ok\n";
    let file1_hex = sumex_core::cas::sha256_hex(file1_bytes);
    l1.put_verified(&file1_hex, file1_bytes).unwrap();

    let file2_bytes = b"step2-payload";
    let file2_hex = sumex_core::cas::sha256_hex(file2_bytes);

    let fetch_calls = Arc::new(AtomicU32::new(0));
    struct CountingRegistry {
        calls: Arc<AtomicU32>,
        hex: String,
        bytes: Vec<u8>,
    }
    #[tonic::async_trait]
    impl pb::worker_registry_service_server::WorkerRegistryService for CountingRegistry {
        async fn register_worker(
            &self,
            _: Request<pb::RegisterWorkerRequest>,
        ) -> Result<Response<pb::RegisterWorkerResponse>, Status> {
            unreachable!()
        }
        async fn heartbeat(
            &self,
            _: Request<pb::HeartbeatRequest>,
        ) -> Result<Response<pb::HeartbeatResponse>, Status> {
            unreachable!()
        }
        async fn deregister_worker(
            &self,
            _: Request<pb::DeregisterWorkerRequest>,
        ) -> Result<Response<pb::DeregisterWorkerResponse>, Status> {
            unreachable!()
        }
        async fn fetch_blobs(
            &self,
            _: Request<pb::FetchBlobsRequest>,
        ) -> Result<Response<pb::FetchBlobsResponse>, Status> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Ok(Response::new(pb::FetchBlobsResponse {
                blobs: vec![pb::BlobChunk {
                    sha256: self.hex.clone(),
                    data: self.bytes.clone(),
                }],
            }))
        }
    }
    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", cp_listener.local_addr().unwrap());
    let reg_svc = CountingRegistry {
        calls: fetch_calls.clone(),
        hex: file2_hex.clone(),
        bytes: file2_bytes.to_vec(),
    };
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(cp_listener);
        let _ = Server::builder()
            .add_service(
                pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
            )
            .serve_with_incoming(incoming)
            .await;
    });

    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "slot-order-w".into(),
        Arc::new(LocalIsolatedRunner),
        l1,
        1,
    ));

    let step1 = mk_test_step(
        "s1",
        vec![
            "sh",
            "-c",
            "sleep 0.15 && pwd && stat -c '%a' bin.sh 2>/dev/null || ls -l bin.sh",
        ],
    );
    let req1 = pb::ExecuteRemoteStepRequest {
        run_id: "r1".into(),
        workspace_token: "ws1".into(),
        control_plane_endpoint: String::new(),
        files: vec![pb::WorkspaceFileEntry {
            path: "bin.sh".into(),
            sha256: file1_hex,
            mode: 0o4755,
            symlink_target: String::new(),
        }],
        step_spec_json: serde_json::to_string(&step1).unwrap(),
        ..Default::default()
    };

    let step2 = mk_test_step("s2", vec!["cat", "f2.txt"]);
    let req2 = pb::ExecuteRemoteStepRequest {
        run_id: "r2".into(),
        workspace_token: "ws2".into(),
        control_plane_endpoint: cp_url,
        files: vec![pb::WorkspaceFileEntry {
            path: "f2.txt".into(),
            sha256: file2_hex,
            mode: 0o644,
            symlink_target: String::new(),
        }],
        step_spec_json: serde_json::to_string(&step2).unwrap(),
        ..Default::default()
    };

    let svc1 = w_svc.clone();
    let t1 = tokio::spawn(async move {
        pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
            svc1.as_ref(),
            Request::new(req1),
        )
        .await
    });
    // Wait until step1 enters the slot and begins executing.
    for _ in 0..50 {
        if w_svc.active_slots_count() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let svc2 = w_svc.clone();
    let t2 = tokio::spawn(async move {
        pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
            svc2.as_ref(),
            Request::new(req2),
        )
        .await
    });

    // While step1 is holding the sole slot, step2 must NOT have materialized or fetched blobs yet.
    tokio::time::sleep(Duration::from_millis(45)).await;
    assert_eq!(
        fetch_calls.load(Ordering::Acquire),
        0,
        "step2 materialized/fetched blobs before acquiring slot_sem"
    );

    let r1 = t1.await.unwrap().unwrap().into_inner();
    let r2 = t2.await.unwrap().unwrap().into_inner();
    assert_eq!(r1.exit_code, 0);
    assert_eq!(r2.exit_code, 0);
    assert_eq!(fetch_calls.load(Ordering::Acquire), 1);

    let stdout1 = String::from_utf8_lossy(&r1.stdout);
    let first_line = stdout1.lines().next().unwrap_or("");
    let expected_ws_prefix = w_dir.path().join("workspaces");
    assert!(
        Path::new(first_line).starts_with(&expected_ws_prefix),
        "workspace '{}' must be under '{}'",
        first_line,
        expected_ws_prefix.display()
    );
    #[cfg(unix)]
    {
        let mode_line = stdout1.lines().nth(1).unwrap_or("").trim();
        assert_eq!(mode_line, "755", "setuid bit 0o4000 must be masked off");
    }
    let remaining_ws = std::fs::read_dir(&expected_ws_prefix)
        .unwrap()
        .filter_map(Result::ok)
        .count();
    assert_eq!(
        remaining_ws, 0,
        "ephemeral step workspace must be cleaned up"
    );
}

#[tokio::test]
async fn hybrid_runner_prevents_heavy_job_starvation_and_slot_hoarding() {
    let srv_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let order = Arc::new(Mutex::new(Vec::<String>::new()));
    struct RecordingRunner {
        order: Arc<Mutex<Vec<String>>>,
    }
    #[async_trait]
    impl SandboxRunner for RecordingRunner {
        fn backend_name(&self) -> &'static str {
            "recording_local"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            step: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            self.order
                .lock()
                .unwrap()
                .push(format!("start:{}", step.id));
            tokio::time::sleep(Duration::from_millis(60)).await;
            self.order.lock().unwrap().push(format!("end:{}", step.id));
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_ms: 60,
                vm_boot_ms: 0,
                runner_backend: "recording_local".into(),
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
    struct UnusedRemote;
    #[async_trait]
    impl SandboxRunner for UnusedRemote {
        fn backend_name(&self) -> &'static str {
            "unused"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            unreachable!()
        }
    }

    let hybrid = Arc::new(HybridSpilloverRunner::new(
        Arc::new(RecordingRunner {
            order: order.clone(),
        }),
        Arc::new(UnusedRemote),
        None,
        registry,
        HybridSpilloverConfig {
            local_slots: 4,
            local_vcpus: 4,
            pool: "warm".into(),
            queue_for_autoscaler: false,
        },
    ));

    let mut light1 = mk_test_step("light-1", vec!["true"]);
    light1.resources.vcpus = 1;
    let mut heavy = mk_test_step("heavy-4", vec!["true"]);
    heavy.resources.vcpus = 4;
    let mut light2 = mk_test_step("light-2", vec!["true"]);
    light2.resources.vcpus = 1;
    let mut light3 = mk_test_step("light-3", vec!["true"]);
    light3.resources.vcpus = 1;

    let h1 = {
        let r = hybrid.clone();
        let ws = ws_dir.path().to_path_buf();
        tokio::spawn(async move { r.execute_step(&ws, &light1).await.unwrap() })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    let h_heavy = {
        let r = hybrid.clone();
        let ws = ws_dir.path().to_path_buf();
        tokio::spawn(async move { r.execute_step(&ws, &heavy).await.unwrap() })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    let h2 = {
        let r = hybrid.clone();
        let ws = ws_dir.path().to_path_buf();
        tokio::spawn(async move { r.execute_step(&ws, &light2).await.unwrap() })
    };
    let h3 = {
        let r = hybrid.clone();
        let ws = ws_dir.path().to_path_buf();
        tokio::spawn(async move { r.execute_step(&ws, &light3).await.unwrap() })
    };

    let _ = tokio::join!(h1, h_heavy, h2, h3);
    let events = order.lock().unwrap().clone();
    let heavy_start_idx = events.iter().position(|e| e == "start:heavy-4").unwrap();
    let light2_start_idx = events.iter().position(|e| e == "start:light-2").unwrap();
    assert!(
        heavy_start_idx < light2_start_idx,
        "light-2 cut ahead of queued heavy-4, starving heavy job! events={events:?}"
    );

    // With local_slots=2, local_vcpus=4: cancelling a queued heavy job must immediately promote
    // waiting light-2 alongside running light-1 without holding a slot permit hostage.
    let order2 = Arc::new(Mutex::new(Vec::<String>::new()));
    let srv_dir2 = tempfile::tempdir().unwrap();
    let cas2 = CasStore::open(srv_dir2.path()).await.unwrap();
    let reg2 = Arc::new(WorkerRegistry::new(cas2, 30_000));
    let hybrid2 = Arc::new(HybridSpilloverRunner::new(
        Arc::new(RecordingRunner {
            order: order2.clone(),
        }),
        Arc::new(UnusedRemote),
        None,
        reg2,
        HybridSpilloverConfig {
            local_slots: 2,
            local_vcpus: 4,
            pool: "warm".into(),
            queue_for_autoscaler: false,
        },
    ));
    let mut slow_l1 = mk_test_step("slow-l1", vec!["true"]);
    slow_l1.resources.vcpus = 1;
    let mut cancel_heavy = mk_test_step("cancel-h", vec!["true"]);
    cancel_heavy.resources.vcpus = 4;
    let mut fast_l2 = mk_test_step("fast-l2", vec!["true"]);
    fast_l2.resources.vcpus = 1;

    let t_l1 = {
        let r = hybrid2.clone();
        let ws = ws_dir.path().to_path_buf();
        tokio::spawn(async move { r.execute_step(&ws, &slow_l1).await.unwrap() })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    let (tx_c, rx_c) = tokio::sync::oneshot::channel::<()>();
    let t_ch = {
        let r = hybrid2.clone();
        let ws = ws_dir.path().to_path_buf();
        tokio::spawn(async move {
            tokio::select! {
                _ = r.execute_step(&ws, &cancel_heavy) => {}
                _ = rx_c => {}
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    let t_l2 = {
        let r = hybrid2.clone();
        let ws = ws_dir.path().to_path_buf();
        tokio::spawn(async move { r.execute_step(&ws, &fast_l2).await.unwrap() })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    let _ = tx_c.send(());
    let _ = tokio::join!(t_l1, t_ch, t_l2);
    let ev2 = order2.lock().unwrap().clone();
    let l1_end = ev2.iter().position(|e| e == "end:slow-l1").unwrap();
    let l2_start = ev2.iter().position(|e| e == "start:fast-l2").unwrap();
    assert!(
        l2_start < l1_end,
        "fast-l2 should overlap slow-l1 once queued heavy job cancels: {ev2:?}"
    );
}

#[tokio::test]
async fn remote_worker_pool_evicts_stale_channels_on_deregister_and_ttl_churn() {
    let srv_dir = tempfile::tempdir().unwrap();
    let w1_dir = tempfile::tempdir().unwrap();
    let w2_dir = tempfile::tempdir().unwrap();
    let w3_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("x.txt"), "x\n").unwrap();

    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 1_000));

    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", cp_listener.local_addr().unwrap());
    let reg_svc = WorkerRegistryGrpcService::new(registry.clone());
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(cp_listener);
        let _ = Server::builder()
            .add_service(
                pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
            )
            .serve_with_incoming(incoming)
            .await;
    });

    let spawn_w = |wid: &str, dir: &Path| {
        let wid = wid.to_string();
        let l1 = Arc::new(L1CasStore::open(dir).unwrap());
        let svc = Arc::new(WorkerNodeServiceImpl::new(
            wid.clone(),
            Arc::new(LocalIsolatedRunner),
            l1,
            1,
        ));
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ep = format!("http://{}", listener.local_addr().unwrap());
            let svc_ret = svc.clone();
            tokio::spawn(async move {
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                let _ = Server::builder()
                    .add_service(
                        pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(svc),
                    )
                    .serve_with_incoming(incoming)
                    .await;
            });
            (wid, ep, svc_ret)
        }
    };

    let (w1_id, w1_ep, _w1_svc) = spawn_w("chan-w1", w1_dir.path()).await;
    let (w2_id, w2_ep, _w2_svc) = spawn_w("chan-w2", w2_dir.path()).await;
    let (w3_id, w3_ep, w3_svc) = spawn_w("chan-w3", w3_dir.path()).await;

    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w1_id.clone(),
        endpoint: w1_ep.clone(),
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: String::new(),
    });
    let mut runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url);
    runner.wait_timeout = Duration::from_millis(20);
    runner.max_dispatch_attempts = 1;
    let step = mk_test_step("ping-x", vec!["cat", "x.txt"]);
    runner.execute_step(ws_dir.path(), &step).await.unwrap();
    assert_eq!(runner.cached_channel_endpoints().await.len(), 1);

    // Deregister w1 and register w2 -> next step must evict w1_ep from channels.
    assert!(registry.deregister_worker(&w1_id));
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w2_id.clone(),
        endpoint: w2_ep.clone(),
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: String::new(),
    });
    runner.execute_step(ws_dir.path(), &step).await.unwrap();
    {
        let chs = runner.cached_channel_endpoints().await;
        assert!(
            !chs.contains(&w1_ep),
            "deregistered channel must be evicted"
        );
        assert!(chs.contains(&w2_ep));
    }

    // Let w2 expire via TTL, register w3 -> next step must evict expired w2_ep.
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w3_id,
        endpoint: w3_ep.clone(),
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: String::new(),
    });
    runner.execute_step(ws_dir.path(), &step).await.unwrap();
    {
        let chs = runner.cached_channel_endpoints().await;
        assert!(!chs.contains(&w2_ep), "expired TTL channel must be evicted");
        assert!(chs.contains(&w3_ep));
    }

    // Also verify failed RPC / Unavailable peer evicts its previously cached channel.
    w3_svc.start_drain();
    assert!(runner.execute_step(ws_dir.path(), &step).await.is_err());
    assert!(
        !runner.cached_channel_endpoints().await.contains(&w3_ep),
        "errored/draining peer channel must be evicted"
    );
}

#[test]
fn issue_307_should_convert_to_total_queue_timeout_truth_table() {
    use crate::cluster::remote_runner::should_convert_to_total_queue_timeout;
    let pool_timeout = RunnerError::PoolQueueTimedOut {
        pool: "warm".into(),
        timeout_ms: 1000,
        active_workers: 0,
        queued_steps: 1,
    };
    let other_err = RunnerError::Remote("connection reset".into());

    assert!(should_convert_to_total_queue_timeout(
        2,
        Duration::from_millis(1),
        &pool_timeout
    ));
    // Boundary: attempt == 1 must stay false even when queue_elapsed > 0 and PoolQueueTimedOut.
    assert!(!should_convert_to_total_queue_timeout(
        1,
        Duration::from_millis(1),
        &pool_timeout
    ));
    // Boundary: queue_elapsed == ZERO must stay false even when attempt > 1 and PoolQueueTimedOut.
    assert!(!should_convert_to_total_queue_timeout(
        2,
        Duration::ZERO,
        &pool_timeout
    ));
    // Non-PoolQueueTimedOut error must stay false even when attempt > 1 and queue_elapsed > 0.
    assert!(!should_convert_to_total_queue_timeout(
        2,
        Duration::from_millis(1),
        &other_err
    ));
}

#[tokio::test]
async fn issue_372_remote_runner_notifies_claim_only_after_worker_slot_acquired() {
    let srv_dir = tempfile::tempdir().unwrap();
    let w_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("in.txt"), "ok\n").unwrap();

    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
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

    let w_l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "w1".into(),
        Arc::new(LocalIsolatedRunner),
        w_l1,
        1,
    ));
    let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
    let w_grpc = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc);
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
        let _ = Server::builder()
            .add_service(w_grpc)
            .serve_with_incoming(incoming)
            .await;
    });
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w1".into(),
        endpoint: w_ep,
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 2048,
        boot_nonce: String::new(),
    });

    let runner = Arc::new(
        RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url)
            .with_no_worker_timeout(Duration::from_secs(5))
            .with_queue_timeout(Duration::from_secs(5)),
    );
    let step1 = mk_test_step("hold-slot", vec!["sh", "-c", "sleep 0.25 && cat in.txt"]);
    let step2 = mk_test_step("wait-slot", vec!["cat", "in.txt"]);
    let claimed_info = Arc::new(std::sync::Mutex::new(None));
    let claimed_cb = claimed_info.clone();
    let ctx2 = StepDispatchContext {
        repo_id: "org/q372".into(),
        on_claimed: Some(sumex_runner::StepClaimCallback::new(move |info| {
            *claimed_cb.lock().unwrap() = Some(info);
        })),
        ..StepDispatchContext::default()
    };

    let r1 = runner.clone();
    let ws1 = ws_dir.path().to_path_buf();
    let h1 = tokio::spawn(async move { r1.execute_step(&ws1, &step1).await });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let r2 = runner.clone();
    let ws2 = ws_dir.path().to_path_buf();
    let h2 = tokio::spawn(async move { r2.execute_step_with_context(&ws2, &step2, &ctx2).await });

    wait_for_queued_steps(&registry, 1).await;
    assert!(
        claimed_info.lock().unwrap().is_none(),
        "step 2 must not fire on_claimed while w1's only slot is held"
    );

    let out1 = h1.await.unwrap().unwrap();
    let out2 = h2.await.unwrap().unwrap();
    assert_eq!(out1.stdout, b"ok\n");
    assert_eq!(out2.stdout, b"ok\n");

    let info = claimed_info
        .lock()
        .unwrap()
        .clone()
        .expect("step 2 must fire on_claimed after acquiring w1");
    assert_eq!(info.worker_id.as_deref(), Some("w1"));
    assert_eq!(info.runner_backend, "remote_worker_pool");
    assert!(
        info.queue_wait_ms > 0,
        "expected positive queue_wait_ms after waiting for w1, got {:?}",
        info
    );
}

#[tokio::test]
async fn issue_427_engine_emits_updated_step_started_on_retry_and_defers_concurrency_permit() {
    use crate::engine::queue::{ConcurrencyScheduler, StepQueueConfig};
    use crate::engine::{PatchSubmission, SumexEngine};
    use sumex_policy::{AuditActor, AuditLog, SecretVault};

    // Part A (#386): Pool A retry claiming worker-1 then worker-2 emits updated StepStarted and
    // records worker-2 + cumulative queue_wait_ms on StepFinished.
    struct RetryClaimRunner;
    #[async_trait]
    impl SandboxRunner for RetryClaimRunner {
        fn backend_name(&self) -> &'static str {
            "remote_worker_pool"
        }
        async fn execute_step(
            &self,
            _workspace_root: &Path,
            _step: &StepSpec,
        ) -> Result<sumex_runner::StepExecutionOutput, RunnerError> {
            unreachable!("engine always calls execute_step_with_context")
        }
        async fn execute_step_with_context(
            &self,
            _workspace_root: &Path,
            _step: &StepSpec,
            ctx: &StepDispatchContext,
        ) -> Result<sumex_runner::StepExecutionOutput, RunnerError> {
            ctx.notify_claimed(sumex_runner::StepClaimInfo {
                runner_backend: "remote_worker_pool".into(),
                worker_id: Some("worker-1".into()),
                vm_boot_ms: 0,
                queue_wait_ms: 50,
            });
            tokio::time::sleep(Duration::from_millis(25)).await;
            ctx.notify_claimed(sumex_runner::StepClaimInfo {
                runner_backend: "remote_worker_pool".into(),
                worker_id: Some("worker-2".into()),
                vm_boot_ms: 0,
                queue_wait_ms: 175,
            });
            Ok(sumex_runner::StepExecutionOutput {
                exit_code: 0,
                stdout: b"ok\n".to_vec(),
                stderr: Vec::new(),
                duration_ms: 10,
                vm_boot_ms: 0,
                runner_backend: "remote_worker_pool".into(),
                worker_id: Some("worker-2".into()),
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

    let retry_dir = tempfile::tempdir().unwrap();
    let pipe_retry = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "retry-claim-telemetry",
  steps: [step("s1", { command: ["true"], cache_policy: "disabled" })]
});"#;
    let retry_cas = CasStore::open(retry_dir.path().join("cas")).await.unwrap();
    let retry_audit = AuditLog::open(retry_dir.path().join("audit.jsonl")).unwrap();
    let retry_engine = Arc::new(SumexEngine::new(
        retry_cas,
        Arc::new(RetryClaimRunner),
        None,
        None,
        retry_audit,
        None,
        SecretVault::new(),
    ));
    let (ev_tx, mut rx) = tokio::sync::mpsc::channel::<pb::RunEvent>(64);
    let actor = AuditActor {
        kind: "AGENT".into(),
        identity: "bot".into(),
        model_name: None,
        model_version: None,
        session_id: Some("sess-427".into()),
        origin_ref: None,
    };
    let res = retry_engine
        .execute_patch_with_events(
            PatchSubmission {
                repo_id: "org/retry-claim".into(),
                base_commit: "a".repeat(40),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipe_retry.as_bytes().to_vec(),
                    mode: None,
                }],
                actor: actor.clone(),
                target_steps: vec![],
                stages: vec![sumex_core::Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            },
            Some(ev_tx),
        )
        .await
        .unwrap();
    assert_eq!(res.steps.len(), 1);
    assert_eq!(res.steps[0].worker_id.as_deref(), Some("worker-2"));
    assert_eq!(res.steps[0].queue_wait_ms, 175);

    let mut started_events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let Some(pb::run_event::Payload::StepStarted(s)) = ev.payload {
            started_events.push((s.worker_id, s.queue_wait_ms));
        }
    }
    assert_eq!(
        started_events,
        vec![("worker-1".to_string(), 50), ("worker-2".to_string(), 175)]
    );

    // Part B (#396): Deferred StepConcurrencyPermit is NOT held while waiting in Pool A queue.
    let srv_dir = tempfile::tempdir().unwrap();
    let w_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("in.txt"), "ok\n").unwrap();
    let pipe_deferred = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "deferred-conc-gate",
  concurrency_limits: { shared: 1 },
  steps: [step("guarded", { command: ["true"], cache_policy: "disabled", concurrency_group: "shared" })]
});"#;

    let cas = CasStore::open(srv_dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas.clone(), 30_000));
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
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

    let w_l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "w1".into(),
        Arc::new(LocalIsolatedRunner),
        w_l1,
        1,
    ));
    let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
    let w_grpc = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc);
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
        let _ = Server::builder()
            .add_service(w_grpc)
            .serve_with_incoming(incoming)
            .await;
    });
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w1".into(),
        endpoint: w_ep,
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 2048,
        boot_nonce: String::new(),
    });

    let pool_runner = Arc::new(
        RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url)
            .with_no_worker_timeout(Duration::from_secs(5))
            .with_queue_timeout(Duration::from_secs(5)),
    );
    let audit = AuditLog::open(srv_dir.path().join("audit.jsonl")).unwrap();
    let engine = Arc::new(
        SumexEngine::new(
            cas,
            pool_runner.clone(),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        )
        .with_step_queue_config(StepQueueConfig {
            group_limits: std::collections::BTreeMap::from([("shared".into(), 1)]),
            queue_wait_timeout: Duration::from_secs(5),
            ..StepQueueConfig::default()
        }),
    );

    let blocker = mk_test_step("blocker", vec!["sh", "-c", "sleep 0.25"]);
    let blocker_ws = ws_dir.path().to_path_buf();
    let blocker_task =
        tokio::spawn(async move { pool_runner.execute_step(&blocker_ws, &blocker).await });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let engine_run = Arc::clone(&engine);
    let run_task = tokio::spawn(async move {
        engine_run
            .execute_patch(PatchSubmission {
                repo_id: "org/deferred-gate".into(),
                base_commit: "b".repeat(40),
                unified_diff: String::new(),
                extra_files: vec![sumex_core::FileDelta {
                    path: ".sumex/pipeline.ts".into(),
                    op: sumex_core::FileDeltaOp::Upsert,
                    content: pipe_deferred.as_bytes().to_vec(),
                    mode: None,
                }],
                actor,
                target_steps: vec![],
                stages: vec![sumex_core::Stage::PrePr],
                speculative_queue: false,
                preapplied_diff: false,
            })
            .await
    });

    wait_for_queued_steps(&registry, 1).await;
    assert_eq!(
        engine.step_queue.snapshot().total_in_flight,
        0,
        "step queued in Pool A must NOT hold the concurrency_group permit"
    );
    let free_permit = engine
        .step_queue
        .try_acquire("shared", Some(1))
        .expect("concurrency_group 'shared' must remain acquirable while Pool A waiter is queued");
    free_permit.release_async().await;

    blocker_task.await.unwrap().unwrap();
    let deferred_res = run_task.await.unwrap().unwrap();
    assert_eq!(deferred_res.steps.len(), 1);
    assert_eq!(deferred_res.steps[0].state, "PASSED");
    assert_eq!(engine.step_queue.snapshot().total_in_flight, 0);
    assert_eq!(engine.step_queue.snapshot().total_queued, 0);
}

#[tokio::test]
async fn issue_406_remote_step_timeout_exceeding_grpc_ceiling_fails_fast() {
    assert_eq!(
        MAX_REMOTE_STEP_TIMEOUT_MS,
        u64::try_from(
            MAX_EXECUTE_RPC_TIMEOUT
                .saturating_sub(DEFAULT_EXECUTE_RPC_OVERHEAD)
                .as_millis()
        )
        .unwrap()
    );
    assert!(
        validate_remote_step_timeout(
            "ok",
            MAX_REMOTE_STEP_TIMEOUT_MS,
            DEFAULT_EXECUTE_RPC_OVERHEAD
        )
        .is_ok()
    );
    let err = validate_remote_step_timeout(
        "too-long",
        MAX_REMOTE_STEP_TIMEOUT_MS + 1,
        DEFAULT_EXECUTE_RPC_OVERHEAD,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("exceeds maximum remote gRPC step timeout")
    );

    let tmp = tempfile::tempdir().unwrap();
    let cas = CasStore::open(tmp.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let pool_a =
        RemoteWorkerPoolRunner::new(Arc::clone(&registry), "default", "http://127.0.0.1:1");
    let ws = tempfile::tempdir().unwrap();
    let mut step = mk_test_step("too-long-a", vec!["true"]);
    step.resources.timeout_ms = MAX_REMOTE_STEP_TIMEOUT_MS + 1;
    let err_a = pool_a.execute_step(ws.path(), &step).await.unwrap_err();
    assert!(err_a.to_string().contains("3600000ms"));

    let pool_b = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: "http://127.0.0.1:1".into(),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:1".into(),
            claim_timeout: Duration::from_secs(2),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap();
    let err_b = pool_b.execute_step(ws.path(), &step).await.unwrap_err();
    assert!(err_b.to_string().contains("3600000ms"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue_451_pool_a_concurrency_gate_no_ping_pong_livelock() {
    use std::sync::atomic::AtomicUsize;

    struct DropCheckPermit {
        on_drop: Arc<dyn Fn() + Send + Sync>,
    }
    impl Drop for DropCheckPermit {
        fn drop(&mut self) {
            (self.on_drop)();
        }
    }
    struct ScriptedGate {
        try_calls: Arc<AtomicUsize>,
        acquire_calls: Arc<AtomicUsize>,
        entered_acquire: Arc<Notify>,
        release_acquire: Arc<Notify>,
        on_permit_drop: Arc<dyn Fn() + Send + Sync>,
    }
    #[async_trait]
    impl sumex_runner::StepConcurrencyGate for ScriptedGate {
        fn try_acquire(
            &self,
        ) -> Result<Option<sumex_runner::ConcurrencyPermitGuard>, sumex_runner::RunnerError>
        {
            let call = self.try_calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                Ok(None)
            } else {
                Ok(Some(Box::new(DropCheckPermit {
                    on_drop: Arc::clone(&self.on_permit_drop),
                })))
            }
        }
        async fn acquire(
            &self,
        ) -> Result<sumex_runner::ConcurrencyPermitGuard, sumex_runner::RunnerError> {
            self.acquire_calls.fetch_add(1, Ordering::SeqCst);
            self.entered_acquire.notify_waiters();
            self.release_acquire.notified().await;
            Ok(Box::new(DropCheckPermit {
                on_drop: Arc::clone(&self.on_permit_drop),
            }))
        }
    }

    let srv_dir = tempfile::tempdir().unwrap();
    let w_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("in.txt"), "ok\n").unwrap();

    let cas = CasStore::open(srv_dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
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

    let w_l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "w-451".into(),
        Arc::new(LocalIsolatedRunner),
        w_l1,
        2,
    ));
    let w_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_ep = format!("http://{}", w_listener.local_addr().unwrap());
    let w_grpc = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc);
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
        let _ = Server::builder()
            .add_service(w_grpc)
            .serve_with_incoming(incoming)
            .await;
    });
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-451".into(),
        endpoint: w_ep,
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 2,
        capacity_memory_mb: 2048,
        boot_nonce: String::new(),
    });

    // Blocker holds 1 slot / 1 vcpu so 1 vcpu stays free for A while C (2 vcpus) sits in wait_queue.
    let blocker = registry
        .try_reserve_resources(
            "warm",
            "org/a",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 512,
                ..Default::default()
            },
        )
        .expect("blocker lease");
    let reg_c = Arc::clone(&registry);
    let c_task = tokio::spawn(async move {
        reg_c
            .acquire_worker_resources_queued_bounded_excluding(
                "warm",
                "org/c",
                StepResourceDemand {
                    vcpus: 2,
                    memory_mb: 512,
                    ..Default::default()
                },
                Duration::from_secs(5),
                Some(Duration::from_secs(5)),
                &HashSet::new(),
            )
            .await
    });
    wait_for_queued_steps(&registry, 1).await;

    let try_calls = Arc::new(AtomicUsize::new(0));
    let acquire_calls = Arc::new(AtomicUsize::new(0));
    let entered_acquire = Arc::new(Notify::new());
    let release_acquire = Arc::new(Notify::new());
    let in_flight_on_permit_drop = Arc::new(AtomicUsize::new(99));
    let reg_chk = Arc::clone(&registry);
    let inf_chk = Arc::clone(&in_flight_on_permit_drop);
    let gate = Arc::new(ScriptedGate {
        try_calls: Arc::clone(&try_calls),
        acquire_calls: Arc::clone(&acquire_calls),
        entered_acquire: Arc::clone(&entered_acquire),
        release_acquire: Arc::clone(&release_acquire),
        on_permit_drop: Arc::new(move || {
            let inf = reg_chk
                .state
                .lock()
                .unwrap()
                .workers
                .get("w-451")
                .map(|w| w.in_flight)
                .unwrap_or(99);
            inf_chk.store(usize::try_from(inf).unwrap(), Ordering::SeqCst);
        }),
    });

    let pool_runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url)
        .with_no_worker_timeout(Duration::from_secs(5))
        .with_queue_timeout(Duration::from_secs(2));
    let mut step_a = mk_test_step("step-a-451", vec!["true"]);
    step_a.resources.vcpus = 1;
    step_a.resources.memory_mb = 512;
    let ctx_a = StepDispatchContext {
        repo_id: "org/a".into(),
        concurrency_gate: Some(sumex_runner::StepConcurrencyGateHandle::new(gate)),
        ..Default::default()
    };
    let ws_a = ws_dir.path().to_path_buf();
    let a_task = tokio::spawn(async move {
        pool_runner
            .execute_step_with_context(&ws_a, &step_a, &ctx_a)
            .await
    });

    tokio::time::timeout(Duration::from_secs(2), entered_acquire.notified())
        .await
        .expect("step A must enter gate.acquire()");
    // Confirm C is still queued while 1 vcpu is free.
    assert_eq!(registry.snapshot().queued_steps, 1);
    release_acquire.notify_waiters();

    let a_res = tokio::time::timeout(Duration::from_secs(2), a_task)
        .await
        .expect("step A must not livelock with queued waiter C")
        .unwrap();
    assert!(a_res.is_ok(), "step A failed: {a_res:?}");
    assert_eq!(
        acquire_calls.load(Ordering::SeqCst),
        1,
        "step A must reserve directly without dropping concurrency permit and re-acquiring"
    );
    assert_eq!(
        in_flight_on_permit_drop.load(Ordering::SeqCst),
        1,
        "Pool A WorkerSlotLease must be dropped BEFORE held_concurrency_permit (only blocker remains)"
    );

    drop(blocker);
    let c_lease = tokio::time::timeout(Duration::from_secs(2), c_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(c_lease);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue_451_hybrid_local_concurrency_gate_no_ping_pong_livelock() {
    use std::sync::atomic::AtomicUsize;

    struct DropCheckPermit {
        on_drop: Arc<dyn Fn() + Send + Sync>,
    }
    impl Drop for DropCheckPermit {
        fn drop(&mut self) {
            (self.on_drop)();
        }
    }
    struct ScriptedGate {
        try_calls: Arc<AtomicUsize>,
        acquire_calls: Arc<AtomicUsize>,
        entered_acquire: Arc<Notify>,
        release_acquire: Arc<Notify>,
        on_permit_drop: Arc<dyn Fn() + Send + Sync>,
    }
    #[async_trait]
    impl sumex_runner::StepConcurrencyGate for ScriptedGate {
        fn try_acquire(
            &self,
        ) -> Result<Option<sumex_runner::ConcurrencyPermitGuard>, sumex_runner::RunnerError>
        {
            let call = self.try_calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                Ok(None)
            } else {
                Ok(Some(Box::new(DropCheckPermit {
                    on_drop: Arc::clone(&self.on_permit_drop),
                })))
            }
        }
        async fn acquire(
            &self,
        ) -> Result<sumex_runner::ConcurrencyPermitGuard, sumex_runner::RunnerError> {
            self.acquire_calls.fetch_add(1, Ordering::SeqCst);
            self.entered_acquire.notify_waiters();
            self.release_acquire.notified().await;
            Ok(Box::new(DropCheckPermit {
                on_drop: Arc::clone(&self.on_permit_drop),
            }))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(tmp.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let pool_a = Arc::new(RemoteWorkerPoolRunner::new(
        Arc::clone(&registry),
        "default",
        "http://127.0.0.1:1",
    ));
    let hybrid = Arc::new(HybridSpilloverRunner::new(
        Arc::new(LocalIsolatedRunner),
        pool_a,
        None,
        registry,
        HybridSpilloverConfig {
            local_slots: 2,
            local_vcpus: 2,
            pool: "default".into(),
            queue_for_autoscaler: false,
        },
    ));

    let blocker = hybrid
        .local_scheduler
        .try_acquire_fast(1)
        .expect("blocker local permit");
    let sched_c = Arc::clone(&hybrid.local_scheduler);
    let c_task = tokio::spawn(async move { sched_c.acquire_queued(2).await });
    tokio::time::timeout(Duration::from_secs(2), async {
        while hybrid
            .local_scheduler
            .state
            .lock()
            .unwrap()
            .wait_queue
            .is_empty()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("C must enqueue in local_scheduler.wait_queue");

    assert!(
        hybrid.local_scheduler.try_acquire_fast(1).is_none(),
        "try_acquire_fast must respect wait_queue"
    );
    let initial_a = hybrid
        .local_scheduler
        .try_acquire_immediate(1)
        .expect("initial permit for A");

    let try_calls = Arc::new(AtomicUsize::new(0));
    let acquire_calls = Arc::new(AtomicUsize::new(0));
    let entered_acquire = Arc::new(Notify::new());
    let release_acquire = Arc::new(Notify::new());
    let used_on_permit_drop = Arc::new(AtomicUsize::new(99));
    let sched_chk = Arc::clone(&hybrid.local_scheduler);
    let used_chk = Arc::clone(&used_on_permit_drop);
    let gate = Arc::new(ScriptedGate {
        try_calls: Arc::clone(&try_calls),
        acquire_calls: Arc::clone(&acquire_calls),
        entered_acquire: Arc::clone(&entered_acquire),
        release_acquire: Arc::clone(&release_acquire),
        on_permit_drop: Arc::new(move || {
            let used = sched_chk.state.lock().unwrap().used_slots;
            used_chk.store(used, Ordering::SeqCst);
        }),
    });

    let mut step_a = mk_test_step("hybrid-a-451", vec!["true"]);
    step_a.resources.vcpus = 1;
    let ctx_a = StepDispatchContext {
        repo_id: "org/h".into(),
        concurrency_gate: Some(sumex_runner::StepConcurrencyGateHandle::new(gate)),
        ..Default::default()
    };
    let hybrid_a = Arc::clone(&hybrid);
    let ws_a = ws_dir.path().to_path_buf();
    let a_task = tokio::spawn(async move {
        hybrid_a
            .run_local_with_permit(&ws_a, &step_a, &ctx_a, initial_a)
            .await
    });

    tokio::time::timeout(Duration::from_secs(2), entered_acquire.notified())
        .await
        .expect("hybrid A must enter gate.acquire()");
    assert!(
        !hybrid
            .local_scheduler
            .state
            .lock()
            .unwrap()
            .wait_queue
            .is_empty()
    );
    release_acquire.notify_waiters();

    let a_res = tokio::time::timeout(Duration::from_secs(2), a_task)
        .await
        .expect("hybrid A must not livelock with queued local waiter C")
        .unwrap();
    assert!(a_res.is_ok(), "hybrid A failed: {a_res:?}");
    assert_eq!(acquire_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        used_on_permit_drop.load(Ordering::SeqCst),
        1,
        "local_permit must be dropped BEFORE held_concurrency_permit (only blocker remains)"
    );

    drop(blocker);
    let c_permit = tokio::time::timeout(Duration::from_secs(2), c_task)
        .await
        .unwrap()
        .unwrap();
    drop(c_permit);
}
