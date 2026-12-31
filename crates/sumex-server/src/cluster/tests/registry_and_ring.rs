// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn sanitize_rel_path_blocks_traversal_and_absolute_paths() {
    assert_eq!(
        sanitize_rel_path("./src/lib.rs").unwrap(),
        PathBuf::from("src/lib.rs")
    );
    assert!(sanitize_rel_path("").is_err());
    assert!(sanitize_rel_path("/etc/passwd").is_err());
    assert!(sanitize_rel_path("../secret").is_err());
    assert!(sanitize_rel_path("a/../../b").is_err());
    assert!(sanitize_rel_path(".").is_err());
}

#[tokio::test]
async fn try_reserve_slot_balances_parallel_load_and_preserves_sequential_affinity() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    for name in ["worker-a", "worker-b", "worker-c"] {
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: name.into(),
            endpoint: format!("http://127.0.0.1:5000{name}"),
            pool: "warm".into(),
            backend: "local_isolated".into(),
            max_slots: 3,
            capacity_vcpus: 0,
            capacity_memory_mb: 0,
            boot_nonce: String::new(),
        });
    }

    // Parallel acquisitions for the same repo spread across all 3 workers (1/1/1 instead of 3/0/0)
    let l1 = registry
        .acquire_worker_slot("warm", "org/monorepo", Duration::from_secs(1))
        .await
        .unwrap();
    let l2 = registry
        .acquire_worker_slot("warm", "org/monorepo", Duration::from_secs(1))
        .await
        .unwrap();
    let l3 = registry
        .acquire_worker_slot("warm", "org/monorepo", Duration::from_secs(1))
        .await
        .unwrap();
    let parallel_set: HashSet<String> = [
        l1.worker_id.clone(),
        l2.worker_id.clone(),
        l3.worker_id.clone(),
    ]
    .into_iter()
    .collect();
    assert_eq!(parallel_set.len(), 3);
    let primary_worker = l1.worker_id.clone();

    drop(l1);
    drop(l2);
    drop(l3);

    // Sequential acquisitions when idle always return to the same Consistent Hashing affinity worker
    let seq1 = registry
        .acquire_worker_slot("warm", "org/monorepo", Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(seq1.worker_id, primary_worker);
    drop(seq1);

    let seq2 = registry
        .acquire_worker_slot("warm", "org/monorepo", Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(seq2.worker_id, primary_worker);
}

#[tokio::test]
async fn graceful_drain_finishes_inflight_and_failover_routes_to_healthy_peer() {
    let srv_dir = tempfile::tempdir().unwrap();
    let w1_dir = tempfile::tempdir().unwrap();
    let w2_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("hello.txt"), "hi\n").unwrap();

    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    // Control plane gRPC registry server
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    let cp_url = format!("http://{reg_addr}");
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

    // Start two live Pool A workers and hold references to their WorkerNodeServiceImpl
    let spawn_live_worker = |wid: &str, dir: &Path| {
        let wid = wid.to_string();
        let l1 = Arc::new(L1CasStore::open(dir).unwrap());
        let svc = Arc::new(WorkerNodeServiceImpl::new(
            wid.clone(),
            Arc::new(LocalIsolatedRunner),
            l1,
            2,
        ));
        let svc_ret = svc.clone();
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let grpc_svc = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(svc);
            tokio::spawn(async move {
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                let _ = Server::builder()
                    .add_service(grpc_svc)
                    .serve_with_incoming(incoming)
                    .await;
            });
            (wid, format!("http://{addr}"), svc_ret)
        }
    };

    let (w1_id, w1_ep, w1_svc) = spawn_live_worker("worker-1", w1_dir.path()).await;
    let (w2_id, w2_ep, _w2_svc) = spawn_live_worker("worker-2", w2_dir.path()).await;

    // Bind and immediately drop a port so TCP connect to worker-dead fails deterministically
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_ep = format!("http://{}", dead_listener.local_addr().unwrap());
    drop(dead_listener);

    let repo_for_dead = {
        let ring = ConsistentHashRing::rebuild(&["worker-dead".into(), w2_id.clone()]);
        (0..64)
            .map(|i| format!("org/dead-pref-{i}"))
            .find(|r| ring.preference_order(r).first().map(String::as_str) == Some("worker-dead"))
            .expect("consistent hash ring selects worker-dead for some repo")
    };
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "worker-dead".into(),
        endpoint: dead_ep,
        pool: "dead-test".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 0,
        capacity_memory_mb: 0,
        boot_nonce: String::new(),
    });
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w2_id.clone(),
        endpoint: w2_ep.clone(),
        pool: "dead-test".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 0,
        capacity_memory_mb: 0,
        boot_nonce: String::new(),
    });

    let dead_runner = RemoteWorkerPoolRunner::new(registry.clone(), "dead-test", cp_url.clone())
        .with_no_worker_timeout(Duration::from_secs(2))
        .with_queue_timeout(Duration::from_secs(5));
    let ok_after_dead = dead_runner
        .execute_step_with_context(
            ws_dir.path(),
            &mk_test_step("ping-ok", vec!["sh", "-c", "printf peer-ok"]),
            &StepDispatchContext {
                repo_id: repo_for_dead.clone(),
                risk_level: "LOW".into(),
                ..StepDispatchContext::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ok_after_dead.exit_code, 0);
    assert_eq!(ok_after_dead.worker_id.as_deref(), Some("worker-2"));
    assert_eq!(ok_after_dead.stdout, b"peer-ok");
    // Single transient connect failure fails over to worker-2 without evicting worker-dead.
    assert!(
        registry
            .snapshot()
            .workers
            .iter()
            .any(|w| w.worker_id == "worker-dead")
    );
    for _ in 1..WORKER_TRANSPORT_FAILURE_THRESHOLD {
        let retry_ok = dead_runner
            .execute_step_with_context(
                ws_dir.path(),
                &mk_test_step("ping-ok", vec!["sh", "-c", "printf peer-ok"]),
                &StepDispatchContext {
                    repo_id: repo_for_dead.clone(),
                    risk_level: "LOW".into(),
                    ..StepDispatchContext::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(retry_ok.exit_code, 0);
        assert_eq!(retry_ok.worker_id.as_deref(), Some("worker-2"));
    }
    assert!(
        registry
            .snapshot()
            .workers
            .iter()
            .all(|w| w.worker_id != "worker-dead")
    );

    // Register worker-1 and worker-2 into the warm pool and pick a repo whose primary is worker-1
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w1_id.clone(),
        endpoint: w1_ep.clone(),
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 0,
        capacity_memory_mb: 0,
        boot_nonce: String::new(),
    });
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w2_id.clone(),
        endpoint: w2_ep,
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 0,
        capacity_memory_mb: 0,
        boot_nonce: String::new(),
    });
    let repo_for_w1 = {
        let ring = ConsistentHashRing::rebuild(&[w1_id.clone(), w2_id.clone()]);
        (0..64)
            .map(|i| format!("org/w1-pref-{i}"))
            .find(|r| ring.preference_order(r).first().map(String::as_str) == Some("worker-1"))
            .expect("consistent hash ring selects worker-1 for some repo")
    };

    // Launch an in-flight 220ms step directly on worker-1 so registry still tries it first
    let mut w1_client =
        pb::worker_node_service_client::WorkerNodeServiceClient::connect(w1_ep.clone())
            .await
            .unwrap();
    let slow_step_json = serde_json::to_string(&mk_test_step(
        "slow-inflight",
        vec!["sh", "-c", "sleep 0.22 && printf drained-ok"],
    ))
    .unwrap();
    let inflight_task = tokio::spawn(async move {
        w1_client
            .execute_remote_step(pb::ExecuteRemoteStepRequest {
                run_id: "r-drain".into(),
                workspace_token: "r-drain".into(),
                control_plane_endpoint: String::new(),
                files: vec![],
                step_spec_json: slow_step_json,
                ..Default::default()
            })
            .await
    });

    for _ in 0..50 {
        if w1_svc.active_slots_count() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(w1_svc.active_slots_count(), 1);
    assert!(!w1_svc.wait_for_drain(Duration::from_millis(20)).await);

    // Start drain: ping must report not-ready and warm runner must fail over to worker-2
    w1_svc.start_drain();
    assert!(w1_svc.is_draining());
    let mut ping_client = pb::worker_node_service_client::WorkerNodeServiceClient::connect(w1_ep)
        .await
        .unwrap();
    let ping_resp = ping_client.ping(pb::WorkerPingRequest {}).await.unwrap();
    assert!(!ping_resp.get_ref().ready);

    let warm_runner = RemoteWorkerPoolRunner::new(registry.clone(), "warm", cp_url.clone())
        .with_no_worker_timeout(Duration::from_secs(2))
        .with_queue_timeout(Duration::from_secs(5));
    let failover_out = warm_runner
        .execute_step_with_context(
            ws_dir.path(),
            &mk_test_step("failover-step", vec!["sh", "-c", "cat hello.txt"]),
            &StepDispatchContext {
                repo_id: repo_for_w1,
                risk_level: "LOW".into(),
                ..StepDispatchContext::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(failover_out.exit_code, 0);
    assert_eq!(failover_out.worker_id.as_deref(), Some("worker-2"));
    assert_eq!(failover_out.stdout, b"hi\n");

    // Re-register worker-1 briefly to exercise graceful_drain deregistering + waiting for inflight
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: w1_id,
        endpoint: "http://127.0.0.1:59999".into(),
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 0,
        capacity_memory_mb: 0,
        boot_nonce: String::new(),
    });
    assert!(
        w1_svc
            .graceful_drain(Some(&cp_url), Duration::from_secs(3))
            .await
    );
    assert!(
        registry
            .snapshot()
            .workers
            .iter()
            .all(|w| w.worker_id != "worker-1")
    );

    let inflight_resp = inflight_task.await.unwrap().unwrap().into_inner();
    assert_eq!(inflight_resp.exit_code, 0);
    assert_eq!(inflight_resp.stdout, b"drained-ok");
}

#[tokio::test]
async fn resource_weighted_scheduling_isolates_heavy_packs_light_and_handles_oversized() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    for name in ["worker-1", "worker-2"] {
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: name.into(),
            endpoint: format!("http://127.0.0.1:5100{name}"),
            pool: "weighted".into(),
            backend: "local_isolated".into(),
            max_slots: 4,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: String::new(),
        });
    }

    // Heavy step #1 consumes all 4 vCPUs on primary worker
    let heavy_1 = registry
        .acquire_worker_resources(
            "weighted",
            "org/app",
            StepResourceDemand {
                vcpus: 4,
                memory_mb: 3072,
                ..Default::default()
            },
            Duration::from_millis(200),
        )
        .await
        .unwrap();
    let snap1 = registry.snapshot();
    assert_eq!(snap1.total_vcpus, 8);
    assert_eq!(snap1.used_vcpus, 4);
    assert_eq!(snap1.total_memory_mb, 8192);
    assert_eq!(snap1.used_memory_mb, 3072);

    // Heavy step #2 must route to the other worker even though primary still has in_flight=1 < max_slots=4
    let heavy_2 = registry
        .acquire_worker_resources(
            "weighted",
            "org/app",
            StepResourceDemand {
                vcpus: 4,
                memory_mb: 2048,
                ..Default::default()
            },
            Duration::from_millis(200),
        )
        .await
        .unwrap();
    assert_ne!(heavy_1.worker_id, heavy_2.worker_id);

    // Both workers at 4/4 vCPUs -> a 1-vCPU step cannot fit
    assert!(
        registry
            .acquire_worker_resources(
                "weighted",
                "org/app",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 256,
                    ..Default::default()
                },
                Duration::from_millis(30),
            )
            .await
            .is_err()
    );

    // Free worker_2 and pack three 1-vCPU / 1024-MB steps onto it
    let freed_worker_id = heavy_2.worker_id.clone();
    drop(heavy_2);
    let l1 = registry
        .acquire_worker_resources(
            "weighted",
            "org/app",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 1024,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    let l2 = registry
        .acquire_worker_resources(
            "weighted",
            "org/app",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 1024,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    let l3 = registry
        .acquire_worker_resources(
            "weighted",
            "org/app",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 1024,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_eq!(l1.worker_id, freed_worker_id);
    assert_eq!(l2.worker_id, freed_worker_id);
    assert_eq!(l3.worker_id, freed_worker_id);
    let snap_packed = registry.snapshot();
    assert_eq!(snap_packed.used_vcpus, 7);
    assert_eq!(snap_packed.used_memory_mb, 6144);

    // 1-vCPU / 2048-MB step cannot fit because remaining memory on freed_worker_id is only 1024 MiB
    assert!(
        registry
            .acquire_worker_resources(
                "weighted",
                "org/app",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 2048,
                    ..Default::default()
                },
                Duration::from_millis(30),
            )
            .await
            .is_err()
    );

    drop(heavy_1);
    drop(l1);
    drop(l2);
    drop(l3);
    let snap_idle = registry.snapshot();
    assert_eq!(snap_idle.used_vcpus, 0);
    assert_eq!(snap_idle.used_memory_mb, 0);

    // Oversized step runs exclusively on an idle 4-vCPU worker by clamping to its full capacity
    let oversized = registry
        .acquire_worker_resources(
            "weighted",
            "org/app",
            StepResourceDemand {
                vcpus: 8,
                memory_mb: 8192,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_eq!(oversized.reserved_vcpus, 4);
    assert_eq!(oversized.reserved_memory_mb, 4096);
    let small_peer = registry
        .acquire_worker_resources(
            "weighted",
            "org/app",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 256,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_ne!(small_peer.worker_id, oversized.worker_id);
    drop(oversized);
    drop(small_peer);

    // When a sufficiently large worker exists, oversized step avoids the smaller workers
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "worker-big".into(),
        endpoint: "http://127.0.0.1:51009".into(),
        pool: "weighted".into(),
        backend: "local_isolated".into(),
        max_slots: 4,
        capacity_vcpus: 8,
        capacity_memory_mb: 16384,
        boot_nonce: String::new(),
    });
    let exact_big = registry
        .acquire_worker_resources(
            "weighted",
            "org/app",
            StepResourceDemand {
                vcpus: 8,
                memory_mb: 8192,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_eq!(exact_big.worker_id, "worker-big");
    assert_eq!(exact_big.reserved_vcpus, 8);
    assert_eq!(exact_big.reserved_memory_mb, 8192);
}

#[tokio::test]
async fn check_fetch_auth_enforces_single_token_and_open_modes() {
    let srv_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    // 1. Primary auth_token only (fetch_only_auth_token is None)
    let primary_only = WorkerRegistryGrpcService::new(registry.clone())
        .with_auth_token(Some("primary-worker-token".into()));
    assert_eq!(
        primary_only
            .check_fetch_auth(&tonic::Request::new(()))
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert_eq!(
        primary_only
            .check_fetch_auth(&with_bearer_auth((), Some("wrong-token")).unwrap())
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert!(
        primary_only
            .check_fetch_auth(&with_bearer_auth((), Some("primary-worker-token")).unwrap())
            .is_ok()
    );

    // 2. Fetch-only auth_token only (auth_token is None)
    let fetch_only = WorkerRegistryGrpcService::new(registry.clone())
        .with_fetch_only_auth_token(Some("pool-b-fetch-token".into()));
    assert_eq!(
        fetch_only
            .check_fetch_auth(&tonic::Request::new(()))
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert_eq!(
        fetch_only
            .check_fetch_auth(&with_bearer_auth((), Some("wrong-token")).unwrap())
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert!(
        fetch_only
            .check_fetch_auth(&with_bearer_auth((), Some("pool-b-fetch-token")).unwrap())
            .is_ok()
    );

    // 3. Neither token configured: unauthenticated requests allowed
    let open = WorkerRegistryGrpcService::new(registry);
    assert!(open.check_fetch_auth(&tonic::Request::new(())).is_ok());
}

#[tokio::test]
async fn fifo_queue_prevents_late_arrival_starvation() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    register_test_worker(&registry, "worker-1", "warm", 4, 4);

    // Case 1: Late arrival cannot steal a newly freed slot on fast path while a waiter is queued.
    let holder = registry
        .acquire_worker_resources_queued_bounded(
            "warm",
            "org/repo",
            StepResourceDemand {
                vcpus: 4,
                memory_mb: 1024,
                ..Default::default()
            },
            Duration::from_secs(5),
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();

    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let w1 = {
        let reg = registry.clone();
        let ord = order.clone();
        tokio::spawn(async move {
            let lease = reg
                .acquire_worker_resources_queued_bounded(
                    "warm",
                    "org/repo",
                    StepResourceDemand {
                        vcpus: 4,
                        memory_mb: 1024,
                        ..Default::default()
                    },
                    Duration::from_secs(5),
                    Some(Duration::from_secs(5)),
                )
                .await
                .unwrap();
            ord.lock().unwrap().push("waiter-1");
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(lease);
        })
    };
    wait_for_queued_steps(&registry, 1).await;

    // Free the slot and immediately invoke a fast-path arrival before waiter-1 runs again.
    drop(holder);
    let w2 = {
        let reg = registry.clone();
        let ord = order.clone();
        async move {
            let lease = reg
                .acquire_worker_resources_queued_bounded(
                    "warm",
                    "org/repo",
                    StepResourceDemand {
                        vcpus: 1,
                        memory_mb: 256,
                        ..Default::default()
                    },
                    Duration::from_secs(5),
                    Some(Duration::from_secs(5)),
                )
                .await
                .unwrap();
            ord.lock().unwrap().push("latecomer");
            drop(lease);
        }
    };
    w2.await;
    w1.await.unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["waiter-1", "latecomer"]);

    // Case 2: Small latecomer cannot cut ahead of a larger queued waiter even if partial vCPUs are free.
    let partial_holder = registry
        .acquire_worker_resources_queued_bounded(
            "warm",
            "org/repo",
            StepResourceDemand {
                vcpus: 2,
                memory_mb: 512,
                ..Default::default()
            },
            Duration::from_secs(5),
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();
    let order2 = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let large_waiter = {
        let reg = registry.clone();
        let ord = order2.clone();
        tokio::spawn(async move {
            let lease = reg
                .acquire_worker_resources_queued_bounded(
                    "warm",
                    "org/repo",
                    StepResourceDemand {
                        vcpus: 4,
                        memory_mb: 1024,
                        ..Default::default()
                    },
                    Duration::from_secs(5),
                    Some(Duration::from_secs(5)),
                )
                .await
                .unwrap();
            ord.lock().unwrap().push("large-head");
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(lease);
        })
    };
    wait_for_queued_steps(&registry, 1).await;

    let small_latecomer = {
        let reg = registry.clone();
        let ord = order2.clone();
        tokio::spawn(async move {
            let lease = reg
                .acquire_worker_resources_queued_bounded(
                    "warm",
                    "org/repo",
                    StepResourceDemand {
                        vcpus: 1,
                        memory_mb: 256,
                        ..Default::default()
                    },
                    Duration::from_secs(5),
                    Some(Duration::from_secs(5)),
                )
                .await
                .unwrap();
            ord.lock().unwrap().push("small-late");
            drop(lease);
        })
    };
    wait_for_queued_steps(&registry, 2).await;

    // While partial_holder is held, small-late must remain queued behind large-head.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(order2.lock().unwrap().is_empty());

    // Different pool does not starve and is not blocked by "warm" waiters, whereas a wildcard
    // "*" arrival must still queue behind an earlier "warm" waiter even when "cold" is idle.
    register_test_worker(&registry, "worker-cold-1", "cold", 1, 1);
    let cold_lease = registry
        .acquire_worker_resources_queued(
            "cold",
            "org/repo",
            StepResourceDemand::default(),
            Duration::from_millis(50),
        )
        .await
        .unwrap();
    drop(cold_lease);

    let wildcard_starved = tokio::spawn({
        let reg = registry.clone();
        async move {
            reg.acquire_worker_resources(
                "*",
                "org/repo",
                StepResourceDemand::default(),
                Duration::from_millis(15),
            )
            .await
        }
    });
    assert!(
        wildcard_starved.await.unwrap().is_err(),
        "wildcard arrival must not bypass queued 'warm' waiter even when 'cold' is idle"
    );

    drop(partial_holder);
    large_waiter.await.unwrap();
    small_latecomer.await.unwrap();
    assert_eq!(*order2.lock().unwrap(), vec!["large-head", "small-late"]);
    assert_eq!(registry.snapshot().queued_steps, 0);
}

#[tokio::test]
async fn fifo_queue_dropping_cancelled_head_immediately_promotes_next_waiter() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    tokio::time::pause();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    register_test_worker(&registry, "worker-1", "warm", 4, 4);

    // Hold 2 of 4 vCPUs: 2 vCPUs are free, so a 1-vCPU second waiter can immediately acquire
    // as soon as the 4-vCPU FIFO head is cancelled — without partial_holder ever changing!
    let partial_holder = registry
        .acquire_worker_resources_queued_bounded(
            "warm",
            "org/repo",
            StepResourceDemand {
                vcpus: 2,
                memory_mb: 512,
                ..Default::default()
            },
            Duration::from_secs(5),
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();

    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let head_handle = {
        let reg = registry.clone();
        tokio::spawn(async move {
            tokio::select! {
                res = reg.acquire_worker_resources_queued_bounded(
                    "warm",
                    "org/repo",
                    StepResourceDemand { vcpus: 4, memory_mb: 1024 , ..Default::default() },
                    Duration::from_secs(5),
                    Some(Duration::from_secs(5)),
                ) => Some(res),
                _ = cancel_rx => None,
            }
        })
    };
    wait_for_queued_steps(&registry, 1).await;

    let second_handle = {
        let reg = registry.clone();
        tokio::spawn(async move {
            reg.acquire_worker_resources_queued_bounded(
                "warm",
                "org/repo",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 256,
                    ..Default::default()
                },
                Duration::from_secs(5),
                Some(Duration::from_secs(5)),
            )
            .await
        })
    };
    wait_for_queued_steps(&registry, 2).await;

    // Cancel the head waiter; QueueWaiterGuard::drop must decrement queued_steps and wake second_handle.
    let _ = cancel_tx.send(());
    assert!(head_handle.await.unwrap().is_none());

    // Must promote well before the 200ms fallback poll interval.
    let promoted_lease = tokio::time::timeout(Duration::from_millis(100), second_handle)
        .await
        .expect("second waiter must be woken immediately when head drops")
        .unwrap()
        .unwrap();
    assert_eq!(registry.snapshot().queued_steps, 0);
    drop(promoted_lease);
    drop(partial_holder);
}

#[tokio::test]
async fn wait_for_drain_wakes_without_lost_wakeup_race() {
    let w_dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "drain-race".into(),
        Arc::new(LocalIsolatedRunner),
        l1,
        1,
    ));

    for _ in 0..200 {
        let guard = ActiveSlotCounterGuard::enter_with_release_notify(
            &w_svc.active_slots,
            &w_svc.drain_notify,
            None,
        );
        let svc_wait = w_svc.clone();
        let waiter =
            tokio::spawn(async move { svc_wait.wait_for_drain(Duration::from_secs(30)).await });
        tokio::task::yield_now().await;
        drop(guard);
        let drained = tokio::time::timeout(Duration::from_millis(200), waiter)
            .await
            .expect("wait_for_drain lost wakeup and hung")
            .unwrap();
        assert!(drained);
    }
}

#[test]
fn step_manifest_filter_retains_cargo_workspace_entrypoints_configs_and_upstream_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    std::fs::create_dir_all(root.join("crates/core/src")).unwrap();
    std::fs::create_dir_all(root.join("crates/cli/src/bin/sub_tool")).unwrap();
    std::fs::create_dir_all(root.join("crates/shared/src")).unwrap();
    std::fs::create_dir_all(root.join("docs")).unwrap();

    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\", \"crates/cli\", \"crates/shared\"]\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/core/src/lib.rs"),
        "pub fn core_api() -> u32 { 1 }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/core/src/secret_mod.rs"),
        "pub fn iface_api() -> u32 { 2 }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/cli/Cargo.toml"),
        "[package]\nname = \"cli\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/cli/src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(
        root.join("crates/cli/src/extra.rs"),
        "pub fn extra_helper() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/cli/src/bin/extra_tool.rs"),
        "fn main() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/cli/src/bin/sub_tool/main.rs"),
        "fn main() {}\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/cli/build.rs"), "fn main() {}\n").unwrap();
    std::fs::write(
        root.join("crates/shared/Cargo.toml"),
        "[package]\nname = \"shared\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/shared/src/lib.rs"),
        "pub fn shared() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/shared/src/helper.rs"),
        "pub fn helper() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("clippy.toml"),
        "too-many-arguments-threshold = 8\n",
    )
    .unwrap();
    std::fs::write(root.join(".clippy.toml"), "disallowed-methods = []\n").unwrap();
    std::fs::write(root.join("rustfmt.toml"), "edition = \"2024\"\n").unwrap();
    std::fs::write(root.join(".rustfmt.toml"), "max_width = 100\n").unwrap();
    std::fs::write(
        root.join("deny.toml"),
        "[licenses]\nallow = [\"Apache-2.0\"]\n",
    )
    .unwrap();
    std::fs::write(root.join("docs/guide.md"), "# User Guide\n").unwrap();

    let index = WorkspaceFileIndex::scan(root).unwrap();
    let ctx = StepDispatchContext {
        repo_id: "org/multi".into(),
        risk_level: "LOW".into(),
        file_hashes: index.files().clone(),
        symlinks: index.symlinks().clone(),
        upstream_inputs: vec!["crates/shared/**".into()],
        ..Default::default()
    };

    let mut scoped_step = mk_test_step("core-scoped", vec!["cargo", "metadata"]);
    scoped_step.inputs = vec!["crates/core/src/lib.rs".into()];
    scoped_step.interface_inputs = vec!["crates/core/src/secret_mod.rs".into()];

    let (entries, _) = build_workspace_manifest(root, &scoped_step, &ctx).unwrap();
    let paths: HashSet<&str> = entries.iter().map(|e| e.path.as_str()).collect();

    // Retained: step.inputs, step.interface_inputs, ctx.upstream_inputs, member entrypoints & build.rs, Rust tool configs
    assert!(paths.contains("Cargo.toml"));
    assert!(paths.contains("crates/core/Cargo.toml"));
    assert!(paths.contains("crates/core/src/lib.rs"));
    assert!(paths.contains("crates/core/src/secret_mod.rs"));
    assert!(paths.contains("crates/cli/Cargo.toml"));
    assert!(paths.contains("crates/cli/src/main.rs"));
    assert!(paths.contains("crates/cli/src/bin/extra_tool.rs"));
    assert!(paths.contains("crates/cli/src/bin/sub_tool/main.rs"));
    assert!(paths.contains("crates/cli/build.rs"));
    assert!(paths.contains("crates/shared/Cargo.toml"));
    assert!(paths.contains("crates/shared/src/lib.rs"));
    assert!(paths.contains("crates/shared/src/helper.rs"));
    assert!(paths.contains("clippy.toml"));
    assert!(paths.contains(".clippy.toml"));
    assert!(paths.contains("rustfmt.toml"));
    assert!(paths.contains(".rustfmt.toml"));
    assert!(paths.contains("deny.toml"));

    // Filtered out: non-entrypoint files in unrelated crates and docs
    assert!(!paths.contains("crates/cli/src/extra.rs"));
    assert!(!paths.contains("docs/guide.md"));

    // Stage filtered entries into a clean tempdir and verify `cargo metadata` succeeds
    let staged = tempfile::tempdir().unwrap();
    for entry in &entries {
        let dst = staged.path().join(&entry.path);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::copy(root.join(&entry.path), &dst).unwrap();
    }
    assert!(!staged.path().join("crates/cli/src/extra.rs").exists());
    assert!(!staged.path().join("docs/guide.md").exists());

    let meta_out = std::process::Command::new("cargo")
        .args([
            "metadata",
            "--manifest-path",
            &staged.path().join("Cargo.toml").to_string_lossy(),
            "--no-deps",
            "--format-version",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        meta_out.status.success(),
        "cargo metadata failed on filtered workspace: {}",
        String::from_utf8_lossy(&meta_out.stderr)
    );
    let meta_stdout = String::from_utf8_lossy(&meta_out.stdout);
    assert!(meta_stdout.contains("\"core\""));
    assert!(meta_stdout.contains("\"cli\""));
    assert!(meta_stdout.contains("\"shared\""));

    // Empty `step.inputs` with non-empty `ctx.upstream_inputs` still produces full manifest
    let empty_inputs_step = mk_test_step("full", vec!["true"]);
    let (full_entries, _) = build_workspace_manifest(root, &empty_inputs_step, &ctx).unwrap();
    assert_eq!(
        full_entries.len(),
        index.files().len() + index.symlinks().len()
    );

    // Invalid glob in `interface_inputs` or `upstream_inputs` safely falls back to full manifest
    let mut bad_iface_step = scoped_step.clone();
    bad_iface_step.interface_inputs = vec!["crates/{unclosed".into()];
    let (bad_iface_entries, _) = build_workspace_manifest(root, &bad_iface_step, &ctx).unwrap();
    assert_eq!(bad_iface_entries.len(), full_entries.len());

    let mut bad_upstream_ctx = ctx.clone();
    bad_upstream_ctx.upstream_inputs = vec!["[unclosed".into()];
    let (bad_upstream_entries, _) =
        build_workspace_manifest(root, &scoped_step, &bad_upstream_ctx).unwrap();
    assert_eq!(bad_upstream_entries.len(), full_entries.len());
}

#[tokio::test]
async fn issue_373_step_resource_demand_tiers_and_fast_lane_sjf_with_bypass_cap() {
    // Verify StepResourceDemand::from_step extracts all fields from StepSpec.
    let mut step_spec = mk_test_step("cov", vec!["cargo", "llvm-cov"]);
    step_spec.resources.vcpus = 4;
    step_spec.resources.memory_mb = 4096;
    step_spec.resources.timeout_ms = 120_000;
    step_spec.priority = sumex_core::StepPriority::High;
    assert_eq!(
        StepResourceDemand::from_step(&step_spec),
        StepResourceDemand {
            vcpus: 4,
            memory_mb: 4096,
            timeout_ms: 120_000,
            priority: sumex_core::StepPriority::High,
        }
    );

    // Explicit priorities override resource heuristics.
    let explicit_high = StepResourceDemand {
        vcpus: 8,
        memory_mb: 16384,
        timeout_ms: 900_000,
        priority: sumex_core::StepPriority::High,
    };
    assert_eq!(explicit_high.scheduling_tier(), 0);

    let explicit_low = StepResourceDemand {
        vcpus: 1,
        memory_mb: 256,
        timeout_ms: 5_000,
        priority: sumex_core::StepPriority::Low,
    };
    assert_eq!(explicit_low.scheduling_tier(), 2);

    // Legacy unspecified timeout stays Normal tier 1 (strict FIFO).
    assert_eq!(StepResourceDemand::default().scheduling_tier(), 1);

    // Automatic heuristics for Normal priority:
    let fast_boundary = StepResourceDemand {
        vcpus: FAST_LANE_MAX_VCPUS,
        memory_mb: FAST_LANE_MAX_MEMORY_MB,
        timeout_ms: FAST_LANE_MAX_TIMEOUT_MS,
        priority: sumex_core::StepPriority::Normal,
    };
    assert_eq!(fast_boundary.scheduling_tier(), 0);

    let mid_vcpu = StepResourceDemand {
        vcpus: FAST_LANE_MAX_VCPUS + 1,
        memory_mb: FAST_LANE_MAX_MEMORY_MB,
        timeout_ms: FAST_LANE_MAX_TIMEOUT_MS,
        priority: sumex_core::StepPriority::Normal,
    };
    assert_eq!(mid_vcpu.scheduling_tier(), 1);

    let heavy_vcpu = StepResourceDemand {
        vcpus: HEAVY_LANE_MIN_VCPUS,
        memory_mb: 512,
        timeout_ms: 60_000,
        priority: sumex_core::StepPriority::Normal,
    };
    let heavy_mem = StepResourceDemand {
        vcpus: 1,
        memory_mb: HEAVY_LANE_MIN_MEMORY_MB,
        timeout_ms: 60_000,
        priority: sumex_core::StepPriority::Normal,
    };
    let heavy_timeout = StepResourceDemand {
        vcpus: 1,
        memory_mb: 512,
        timeout_ms: HEAVY_LANE_MIN_TIMEOUT_MS,
        priority: sumex_core::StepPriority::Normal,
    };
    assert_eq!(heavy_vcpu.scheduling_tier(), 2);
    assert_eq!(heavy_mem.scheduling_tier(), 2);
    assert_eq!(heavy_timeout.scheduling_tier(), 2);

    // Pure queue selection + anti-starvation bypass cap verification.
    let heavy = StepResourceDemand {
        vcpus: 4,
        memory_mb: 4096,
        timeout_ms: 600_000,
        priority: sumex_core::StepPriority::Normal,
    };
    let fast_a = StepResourceDemand {
        vcpus: 1,
        memory_mb: 512,
        timeout_ms: 30_000,
        priority: sumex_core::StepPriority::Normal,
    };
    let fast_b = StepResourceDemand {
        vcpus: 1,
        memory_mb: 512,
        timeout_ms: 10_000,
        priority: sumex_core::StepPriority::Normal,
    };
    let mut q = std::collections::VecDeque::from([
        QueuedWaiter {
            ticket_id: 1,
            pool: "warm".into(),
            demand: heavy,
            bypass_count: 0,
            excluded_workers: HashSet::new(),
        },
        QueuedWaiter {
            ticket_id: 2,
            pool: "warm".into(),
            demand: fast_a,
            bypass_count: 0,
            excluded_workers: HashSet::new(),
        },
        QueuedWaiter {
            ticket_id: 3,
            pool: "warm".into(),
            demand: fast_b,
            bypass_count: 0,
            excluded_workers: HashSet::new(),
        },
        QueuedWaiter {
            ticket_id: 4,
            pool: "warm".into(),
            demand: fast_a,
            bypass_count: 0,
            excluded_workers: HashSet::new(),
        },
    ]);

    // 1st claim picks shortest fast job (ticket 3, 10s), incrementing bypass on tickets 1 & 2.
    assert_eq!(
        WorkerRegistry::select_next_pool_waiter_ticket(&q, "warm"),
        Some(3)
    );
    WorkerRegistry::claim_pool_waiter_ticket(&mut q, 3, "warm");
    assert_eq!(q[0].bypass_count, 1);
    assert_eq!(q[1].bypass_count, 1);

    // 2nd claim picks next fast job (ticket 2, 30s), hitting bypass cap (2) on ticket 1.
    assert_eq!(
        WorkerRegistry::select_next_pool_waiter_ticket(&q, "warm"),
        Some(2)
    );
    WorkerRegistry::claim_pool_waiter_ticket(&mut q, 2, "warm");
    assert_eq!(q[0].bypass_count, POOL_A_MAX_SHORT_STEP_BYPASSES);

    // 3rd claim MUST promote oldest heavy ticket 1 unconditionally (anti-starvation).
    assert_eq!(
        WorkerRegistry::select_next_pool_waiter_ticket(&q, "warm"),
        Some(1)
    );
}

#[tokio::test]
async fn issue_373_multi_worker_fast_lane_backfills_while_heavy_waits_to_drain() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    for name in ["w0", "w1", "w2"] {
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: name.into(),
            endpoint: format!("http://127.0.0.1:5200{name}"),
            pool: "burst".into(),
            backend: "local_isolated".into(),
            max_slots: 4,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: String::new(),
        });
    }

    // Spread load across 3 workers: one full (4/4), two partially occupied (2/4 each).
    let hold_full = registry
        .acquire_worker_resources(
            "burst",
            "org/repo-full",
            StepResourceDemand {
                vcpus: 4,
                memory_mb: 4096,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    let hold_half_a = registry
        .acquire_worker_resources(
            "burst",
            "org/repo-a",
            StepResourceDemand {
                vcpus: 2,
                memory_mb: 1024,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    let hold_half_b = registry
        .acquire_worker_resources(
            "burst",
            "org/repo-b",
            StepResourceDemand {
                vcpus: 2,
                memory_mb: 1024,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_ne!(hold_full.worker_id, hold_half_a.worker_id);
    assert_ne!(hold_full.worker_id, hold_half_b.worker_id);
    assert_ne!(hold_half_a.worker_id, hold_half_b.worker_id);

    // Enqueue a heavy 4-vCPU step that already exhausted its bypass cap, plus a fast 1-vCPU step.
    let heavy_demand = StepResourceDemand {
        vcpus: 4,
        memory_mb: 4096,
        timeout_ms: 600_000,
        priority: sumex_core::StepPriority::Low,
    };
    let light_demand = StepResourceDemand {
        vcpus: 1,
        memory_mb: 512,
        timeout_ms: 30_000,
        priority: sumex_core::StepPriority::High,
    };
    let empty_excl = HashSet::new();
    let heavy_guard = QueueWaiterGuard::enter(&registry, "burst", heavy_demand, &empty_excl);
    {
        let mut q = registry.wait_queue.lock().unwrap();
        q[0].bypass_count = POOL_A_MAX_SHORT_STEP_BYPASSES;
    }
    let light_guard = QueueWaiterGuard::enter(&registry, "burst", light_demand, &empty_excl);

    // Heavy head cannot fit anywhere yet.
    assert!(
        registry
            .try_reserve_for_waiter(
                heavy_guard.ticket_id,
                "burst",
                "org/heavy",
                heavy_demand,
                &empty_excl,
            )
            .is_none()
    );

    // Reserved least-loaded worker is min by (in_flight, load_milli, worker_id) among the two 2/4 workers.
    let reserved_wid = hold_half_a
        .worker_id
        .clone()
        .min(hold_half_b.worker_id.clone());
    let expected_backfill_wid = if reserved_wid == hold_half_a.worker_id {
        hold_half_b.worker_id.clone()
    } else {
        hold_half_a.worker_id.clone()
    };

    // Fast-lane step immediately backfills onto the non-reserved 2/4 worker!
    let light_lease = registry
        .try_reserve_for_waiter(
            light_guard.ticket_id,
            "burst",
            "org/light",
            light_demand,
            &empty_excl,
        )
        .expect("light fast-lane step must backfill onto non-reserved worker");
    assert_eq!(light_lease.worker_id, expected_backfill_wid);
    drop(light_guard);

    // Releasing the reserved worker immediately lets the heavy step claim it!
    if reserved_wid == hold_half_a.worker_id {
        drop(hold_half_a);
    } else {
        drop(hold_half_b);
    }
    let heavy_lease = registry
        .try_reserve_for_waiter(
            heavy_guard.ticket_id,
            "burst",
            "org/heavy",
            heavy_demand,
            &empty_excl,
        )
        .expect("heavy head must immediately claim drained reserved worker");
    assert_eq!(heavy_lease.worker_id, reserved_wid);
    drop(heavy_guard);
    drop(heavy_lease);
    drop(light_lease);
    drop(hold_full);

    // Direct evaluate_worker_fit check: occupied_slots == 0 with non-zero used_vcpus must reject oversized.
    let partially_used_worker = WorkerInfo {
        worker_id: "w-used".into(),
        endpoint: "http://127.0.0.1:52999".into(),
        pool: "burst".into(),
        backend: "local_isolated".into(),
        max_slots: 4,
        effective_slots: 4,
        in_flight: 0,
        reported_active_slots: 0,
        capacity_vcpus: 4,
        used_vcpus: 1,
        capacity_memory_mb: 4096,
        used_memory_mb: 0,
        l1_cached_blobs: 0,
        pressure: None,
        pressure_tier: PressureTier::Normal,
        last_seen_unix_ms: 0,
        peer_identity: None,
    };
    assert_eq!(
        WorkerRegistry::evaluate_worker_fit(
            &partially_used_worker,
            StepResourceDemand {
                vcpus: 5,
                memory_mb: 512,
                ..Default::default()
            }
        ),
        None
    );
    let mem_used_worker = WorkerInfo {
        used_vcpus: 0,
        used_memory_mb: 512,
        ..partially_used_worker
    };
    assert_eq!(
        WorkerRegistry::evaluate_worker_fit(
            &mem_used_worker,
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 5000,
                ..Default::default()
            }
        ),
        None
    );

    // Equal-tier and head-can-fit backfill boundary checks on 2 idle/partially-used 4/4096 workers.
    let dir2 = tempfile::tempdir().unwrap();
    let cas2 = CasStore::open(dir2.path()).await.unwrap();
    let reg2 = Arc::new(WorkerRegistry::new(cas2, 30_000));
    for name in ["a", "b"] {
        reg2.register_worker(&pb::RegisterWorkerRequest {
            worker_id: name.into(),
            endpoint: format!("http://127.0.0.1:5210{name}"),
            pool: "bf".into(),
            backend: "local_isolated".into(),
            max_slots: 4,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: String::new(),
        });
    }
    let h_a = reg2
        .acquire_worker_resources(
            "bf",
            "org/a",
            StepResourceDemand {
                vcpus: 2,
                memory_mb: 1024,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    let h_b = reg2
        .acquire_worker_resources(
            "bf",
            "org/b",
            StepResourceDemand {
                vcpus: 2,
                memory_mb: 1024,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();

    // 1. Exact capacity (4, 4096) head is NOT oversized -> same-tier waiter must NOT backfill.
    {
        let exact_head = QueueWaiterGuard::enter(
            &reg2,
            "bf",
            StepResourceDemand {
                vcpus: 4,
                memory_mb: 4096,
                ..Default::default()
            },
            &empty_excl,
        );
        let same_tier_w = QueueWaiterGuard::enter(
            &reg2,
            "bf",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 512,
                ..Default::default()
            },
            &empty_excl,
        );
        assert!(
            reg2.try_reserve_for_waiter(
                same_tier_w.ticket_id,
                "bf",
                "org/w",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 512,
                    ..Default::default()
                },
                &empty_excl,
            )
            .is_none()
        );
        drop(same_tier_w);
        drop(exact_head);
    }

    // 1b. Non-oversized head (3, 512) with 2 vCPU used on each worker -> must NOT backfill
    //     (kills `capacity_vcpus < head_vcpus` -> `>` at head_is_oversized).
    {
        let narrow_head = QueueWaiterGuard::enter(
            &reg2,
            "bf",
            StepResourceDemand {
                vcpus: 3,
                memory_mb: 512,
                ..Default::default()
            },
            &empty_excl,
        );
        let small_w = QueueWaiterGuard::enter(
            &reg2,
            "bf",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 512,
                ..Default::default()
            },
            &empty_excl,
        );
        assert!(
            reg2.try_reserve_for_waiter(
                small_w.ticket_id,
                "bf",
                "org/w",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 512,
                    ..Default::default()
                },
                &empty_excl,
            )
            .is_none()
        );
        drop(small_w);
        drop(narrow_head);
    }

    // 2. Oversized only by memory (4, 4097) at same tier -> non-oversized waiter MUST backfill.
    {
        let mem_over_head = QueueWaiterGuard::enter(
            &reg2,
            "bf",
            StepResourceDemand {
                vcpus: 4,
                memory_mb: 4097,
                ..Default::default()
            },
            &empty_excl,
        );
        let small_w = QueueWaiterGuard::enter(
            &reg2,
            "bf",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 512,
                ..Default::default()
            },
            &empty_excl,
        );
        let bf_lease = reg2
            .try_reserve_for_waiter(
                small_w.ticket_id,
                "bf",
                "org/w",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 512,
                    ..Default::default()
                },
                &empty_excl,
            )
            .expect("memory-oversized head must allow small backfill at same tier");
        drop(bf_lease);
        drop(small_w);
        drop(mem_over_head);
    }

    // 3. Low head (4, 4096) with same-tier Low waiter -> must NOT backfill (kills `<` -> `<=`).
    {
        let low_head = QueueWaiterGuard::enter(&reg2, "bf", heavy_demand, &empty_excl);
        let low_small = StepResourceDemand {
            vcpus: 1,
            memory_mb: 512,
            timeout_ms: heavy_demand.timeout_ms,
            priority: sumex_core::StepPriority::Low,
        };
        let low_w = QueueWaiterGuard::enter(&reg2, "bf", low_small, &empty_excl);
        assert!(
            reg2.try_reserve_for_waiter(low_w.ticket_id, "bf", "org/lw", low_small, &empty_excl)
                .is_none()
        );
        drop(low_w);
        drop(low_head);
    }

    // 4. Low head with bypass_count at cap when one worker IS idle (head_can_fit_now == true) ->
    //    High waiter must NOT backfill ahead of the runnable head.
    drop(h_a);
    {
        let low_head = QueueWaiterGuard::enter(&reg2, "bf", heavy_demand, &empty_excl);
        {
            let mut q = reg2.wait_queue.lock().unwrap();
            q[0].bypass_count = POOL_A_MAX_SHORT_STEP_BYPASSES;
        }
        let high_w = QueueWaiterGuard::enter(&reg2, "bf", light_demand, &empty_excl);
        assert!(
            reg2.try_reserve_for_waiter(
                high_w.ticket_id,
                "bf",
                "org/hw",
                light_demand,
                &empty_excl,
            )
            .is_none()
        );
        drop(high_w);
        drop(low_head);
    }
    drop(h_b);

    // 5. Both workers idle: memory-oversized head (4, 4097) + oversized waiter (1, 5000) ->
    //    waiter does NOT fit anywhere (`&&` must not become `||`), so no backfill lease.
    {
        let mem_over_head = QueueWaiterGuard::enter(
            &reg2,
            "bf",
            StepResourceDemand {
                vcpus: 4,
                memory_mb: 4097,
                ..Default::default()
            },
            &empty_excl,
        );
        let over_w = QueueWaiterGuard::enter(
            &reg2,
            "bf",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 5000,
                ..Default::default()
            },
            &empty_excl,
        );
        assert!(
            reg2.try_reserve_for_waiter(
                over_w.ticket_id,
                "bf",
                "org/ow",
                StepResourceDemand {
                    vcpus: 1,
                    memory_mb: 5000,
                    ..Default::default()
                },
                &empty_excl,
            )
            .is_none()
        );
        drop(over_w);
        drop(mem_over_head);
    }

    // 6. Intra-tier `tier 0` backfill (#396): smaller tier-0 waiter backfills while larger
    //    tier-0 head cannot fit yet, bounded by `POOL_A_MAX_SHORT_STEP_BYPASSES`.
    let reg3 = Arc::new(WorkerRegistry::new(
        CasStore::open(dir.path().join("t0")).await.unwrap(),
        30_000,
    ));
    for name in ["t0-a", "t0-b"] {
        reg3.register_worker(&pb::RegisterWorkerRequest {
            worker_id: name.into(),
            endpoint: format!("http://127.0.0.1:5300{name}"),
            pool: "t0".into(),
            backend: "local_isolated".into(),
            max_slots: 4,
            capacity_vcpus: 4,
            capacity_memory_mb: 4096,
            boot_nonce: String::new(),
        });
    }
    let _hold_a = reg3
        .acquire_worker_resources(
            "t0",
            "org/ha",
            StepResourceDemand {
                vcpus: 3,
                memory_mb: 512,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    let _hold_b = reg3
        .acquire_worker_resources(
            "t0",
            "org/hb",
            StepResourceDemand {
                vcpus: 3,
                memory_mb: 512,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    let t0_head_demand = StepResourceDemand {
        vcpus: 2,
        memory_mb: 2048,
        timeout_ms: 60_000,
        priority: sumex_core::StepPriority::Normal,
    };
    let t0_small_demand = StepResourceDemand {
        vcpus: 1,
        memory_mb: 512,
        timeout_ms: 30_000,
        priority: sumex_core::StepPriority::Normal,
    };
    assert_eq!(t0_head_demand.scheduling_tier(), 0);
    assert_eq!(t0_small_demand.scheduling_tier(), 0);
    let t0_head = QueueWaiterGuard::enter(&reg3, "t0", t0_head_demand, &empty_excl);
    let t0_small = QueueWaiterGuard::enter(&reg3, "t0", t0_small_demand, &empty_excl);
    assert!(
        reg3.try_reserve_for_waiter(
            t0_head.ticket_id,
            "t0",
            "org/head",
            t0_head_demand,
            &empty_excl,
        )
        .is_none()
    );
    let bf_t0 = reg3
        .try_reserve_for_waiter(
            t0_small.ticket_id,
            "t0",
            "org/small",
            t0_small_demand,
            &empty_excl,
        )
        .expect("smaller tier-0 waiter must backfill onto non-reserved sibling worker");
    assert_eq!(reg3.wait_queue.lock().unwrap()[0].bypass_count, 1);
    drop(bf_t0);
    drop(t0_small);

    // Once head hits POOL_A_MAX_SHORT_STEP_BYPASSES, intra-tier tier-0 backfill must stop.
    {
        let mut q = reg3.wait_queue.lock().unwrap();
        q[0].bypass_count = POOL_A_MAX_SHORT_STEP_BYPASSES;
    }
    let t0_small_capped = QueueWaiterGuard::enter(&reg3, "t0", t0_small_demand, &empty_excl);
    assert!(
        reg3.try_reserve_for_waiter(
            t0_small_capped.ticket_id,
            "t0",
            "org/capped",
            t0_small_demand,
            &empty_excl,
        )
        .is_none()
    );
    drop(t0_small_capped);
    drop(t0_head);
}
