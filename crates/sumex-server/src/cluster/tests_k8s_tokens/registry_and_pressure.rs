// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn issue_204_boot_nonce_mismatch_rotates_generation_and_prunes_stale_leases() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-restart".into(),
        endpoint: "http://127.0.0.1:55111".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 2,
        capacity_vcpus: 4,
        capacity_memory_mb: 4096,
        boot_nonce: "nonce-1".into(),
    });
    assert!(registry.heartbeat(&pb::HeartbeatRequest {
        worker_id: "w-restart".into(),
        active_slots: 0,
        l1_cached_blobs: 42,
        pressure: None,
    }));
    let stale_lease = registry
        .acquire_worker_resources(
            "warm",
            "org/app",
            StepResourceDemand {
                vcpus: 2,
                memory_mb: 2048,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    let gen1 = stale_lease.generation;
    let topo_before = registry.topology_version();

    // Same worker_id + same endpoint + SAME boot_nonce preserves generation, leases, and L1 count.
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-restart".into(),
        endpoint: "http://127.0.0.1:55111".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 2,
        capacity_vcpus: 4,
        capacity_memory_mb: 4096,
        boot_nonce: "nonce-1".into(),
    });
    let snap_same = registry.snapshot();
    assert_eq!(snap_same.workers[0].l1_cached_blobs, 42);
    assert_eq!(snap_same.workers[0].in_flight, 1);
    assert_eq!(registry.topology_version(), topo_before);

    // Same worker_id + same endpoint + DIFFERENT boot_nonce rotates generation, prunes stale leases,
    // resets L1 cache counter, and bumps topology_version.
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-restart".into(),
        endpoint: "http://127.0.0.1:55111".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 2,
        capacity_vcpus: 4,
        capacity_memory_mb: 4096,
        boot_nonce: "nonce-2".into(),
    });
    let snap_rotated = registry.snapshot();
    assert_eq!(snap_rotated.workers[0].l1_cached_blobs, 0);
    assert_eq!(snap_rotated.workers[0].in_flight, 0);
    assert!(registry.topology_version() > topo_before);
    assert!(
        !registry.deregister_worker_if_generation("w-restart", gen1),
        "stale generation must not evict new boot_nonce generation"
    );
    drop(stale_lease);
    assert_eq!(registry.snapshot().workers[0].in_flight, 0);
}

#[tokio::test]
async fn issue_204_non_idempotent_stage_guards_post_dispatch_unavailable_retry() {
    struct ScriptedWorker {
        hits: Arc<AtomicU64>,
        draining: bool,
        fail_unavailable: bool,
        seed_outcome: &'static str,
        seed_ms: u64,
    }

    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for ScriptedWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "scripted".into(),
                backend: "mock".into(),
                kernel_release: "test".into(),
                ready: !self.draining,
                max_slots: 0,
            }))
        }

        async fn execute_remote_step(
            &self,
            _req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            if self.draining {
                return Err(Status::unavailable("worker 'w1' is draining"));
            }
            if self.fail_unavailable {
                return Err(Status::unavailable("connection reset after dispatch"));
            }
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "mock".into(),
                worker_id: "peer".into(),
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_files: vec![],
                output_blobs: vec![],
                compile_cache_seed_outcome: self.seed_outcome.into(),
                compile_cache_seed_ms: self.seed_ms,
                compiler_cache_hits: 0,
                compiler_cache_misses: 0,
                seed_hydration_outcome: String::new(),
                seed_hydration_ms: 0,
                mutant_cache_updates: Vec::new(),
            }))
        }
    }

    async fn spawn_worker_with_seed(
        draining: bool,
        fail_unavailable: bool,
        seed_outcome: &'static str,
        seed_ms: u64,
    ) -> (String, Arc<AtomicU64>) {
        let hits = Arc::new(AtomicU64::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let svc = ScriptedWorker {
            hits: hits.clone(),
            draining,
            fail_unavailable,
            seed_outcome,
            seed_ms,
        };
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let _ = tonic::transport::Server::builder()
                .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(svc))
                .serve_with_incoming(incoming)
                .await;
        });
        (format!("http://{addr}"), hits)
    }

    async fn spawn_worker(draining: bool, fail_unavailable: bool) -> (String, Arc<AtomicU64>) {
        spawn_worker_with_seed(draining, fail_unavailable, "", 0).await
    }

    fn pick_repo_routing_first(first_id: &str, second_id: &str) -> String {
        let ring = ConsistentHashRing::rebuild(&[first_id.to_string(), second_id.to_string()]);
        for i in 0..10_000 {
            let candidate = format!("org/route-{i}");
            if ring
                .preference_order(&candidate)
                .first()
                .map(String::as_str)
                == Some(first_id)
            {
                return candidate;
            }
        }
        panic!("failed to find repo routing first to {first_id}");
    }

    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let (ep_fail, hits_fail) = spawn_worker(false, true).await;
    let (ep_peer, hits_peer) = spawn_worker(false, false).await;
    let (ep_ok, hits_ok) = spawn_worker(false, false).await;

    let mut post_step = super::tests::mk_test_step("deploy", vec!["echo", "deploy"]);
    post_step.stage = Stage::PostMerge;

    // 1. Post-dispatch Unavailable on PostMerge must NOT retry on same or peer worker.
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-fail".into(),
        endpoint: ep_fail,
        pool: "non-idem".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "b1".into(),
    });
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-peer".into(),
        endpoint: ep_peer,
        pool: "non-idem".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "p1".into(),
    });
    let runner = RemoteWorkerPoolRunner::new(registry.clone(), "non-idem", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_millis(500))
        .with_queue_timeout(Duration::from_secs(3));
    let ctx_non_idem = StepDispatchContext {
        repo_id: pick_repo_routing_first("w-fail", "w-peer"),
        ..StepDispatchContext::default()
    };
    let err = runner
        .execute_step_with_context(&ws, &post_step, &ctx_non_idem)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("connection reset"));
    assert_eq!(hits_fail.load(Ordering::SeqCst), 1);
    assert_eq!(hits_peer.load(Ordering::SeqCst), 0);

    // 2. Pre-execution "is draining" on PostMerge MUST still fail over to peer worker.
    let (ep_drain, hits_drain) = spawn_worker(true, false).await;
    let reg2 = Arc::new(WorkerRegistry::new(
        CasStore::open(dir.path().join("cas2")).await.unwrap(),
        30_000,
    ));
    reg2.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-drain".into(),
        endpoint: ep_drain,
        pool: "drain-pool".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "d1".into(),
    });
    reg2.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-ok".into(),
        endpoint: ep_ok,
        pool: "drain-pool".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "o1".into(),
    });
    let runner2 = RemoteWorkerPoolRunner::new(reg2, "drain-pool", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_millis(500))
        .with_queue_timeout(Duration::from_secs(3));
    let ctx_drain = StepDispatchContext {
        repo_id: pick_repo_routing_first("w-drain", "w-ok"),
        ..StepDispatchContext::default()
    };
    let out_drain = runner2
        .execute_step_with_context(&ws, &post_step, &ctx_drain)
        .await
        .unwrap();
    assert_eq!(out_drain.exit_code, 0);
    assert!(out_drain.compile_cache_seed_outcome.is_none());
    assert_eq!(out_drain.compile_cache_seed_ms, 0);
    assert_eq!(hits_drain.load(Ordering::SeqCst), 1);
    assert!(hits_ok.load(Ordering::SeqCst) >= 1);

    // 2b. Non-empty compile_cache_seed_outcome propagates through RemoteWorkerPoolRunner.
    let (ep_seed, _) = spawn_worker_with_seed(false, false, "hit_copy", 9).await;
    let reg_seed = Arc::new(WorkerRegistry::new(
        CasStore::open(dir.path().join("cas_seed")).await.unwrap(),
        30_000,
    ));
    reg_seed.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-seed".into(),
        endpoint: ep_seed,
        pool: "seed-pool".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "s1".into(),
    });
    let runner_seed = RemoteWorkerPoolRunner::new(reg_seed, "seed-pool", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_millis(500))
        .with_queue_timeout(Duration::from_secs(3));
    let out_seed = runner_seed
        .execute_step_with_context(&ws, &post_step, &StepDispatchContext::default())
        .await
        .unwrap();
    assert_eq!(
        out_seed.compile_cache_seed_outcome.as_deref(),
        Some("hit_copy")
    );
    assert_eq!(out_seed.compile_cache_seed_ms, 9);

    // 3. PrePr step continues to fail over on post-dispatch Unavailable.
    let (ep_fail2, hits_fail2) = spawn_worker(false, true).await;
    let (ep_ok2, hits_ok2) = spawn_worker(false, false).await;
    let reg3 = Arc::new(WorkerRegistry::new(
        CasStore::open(dir.path().join("cas3")).await.unwrap(),
        30_000,
    ));
    reg3.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-fail2".into(),
        endpoint: ep_fail2,
        pool: "prepr-pool".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "f2".into(),
    });
    reg3.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-ok2".into(),
        endpoint: ep_ok2,
        pool: "prepr-pool".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "o2".into(),
    });
    let runner3 = RemoteWorkerPoolRunner::new(reg3, "prepr-pool", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_millis(500))
        .with_queue_timeout(Duration::from_secs(3));
    let pre_step = super::tests::mk_test_step("check", vec!["echo", "ok"]);
    let ctx_prepr = StepDispatchContext {
        repo_id: pick_repo_routing_first("w-fail2", "w-ok2"),
        ..StepDispatchContext::default()
    };
    let out = runner3
        .execute_step_with_context(&ws, &pre_step, &ctx_prepr)
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(hits_fail2.load(Ordering::SeqCst) >= 1);
    assert_eq!(hits_ok2.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn issue_204_oversized_head_waiter_reserves_one_worker_and_allows_backfill() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    super::tests::register_test_worker(&registry, "worker-a", "bf", 2, 4);
    super::tests::register_test_worker(&registry, "worker-b", "bf", 2, 4);

    // Occupy both workers with 1-vCPU leases so an oversized (8-vCPU) head waiter must queue.
    let holder_1 = registry
        .acquire_worker_resources_queued_bounded(
            "bf",
            "org/repo-1",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 512,
                ..Default::default()
            },
            Duration::from_secs(5),
            Some(Duration::from_secs(3)),
        )
        .await
        .unwrap();
    let holder_2 = registry
        .acquire_worker_resources_queued_bounded(
            "bf",
            "org/repo-2",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 512,
                ..Default::default()
            },
            Duration::from_secs(5),
            Some(Duration::from_secs(3)),
        )
        .await
        .unwrap();
    assert_ne!(holder_1.worker_id, holder_2.worker_id);

    // Enqueue oversized head waiter (8 vCPUs > 4 on every worker).
    let reg_head = registry.clone();
    let head_task = tokio::spawn(async move {
        reg_head
            .acquire_worker_resources_queued_bounded(
                "bf",
                "org/big",
                StepResourceDemand {
                    vcpus: 8,
                    memory_mb: 8192,
                    ..Default::default()
                },
                Duration::from_secs(5),
                Some(Duration::from_secs(3)),
            )
            .await
            .unwrap()
    });
    super::tests::wait_for_queued_steps(&registry, 1).await;

    // Smaller waiter behind oversized head waiter must backfill onto the non-reserved worker.
    let backfill_lease = tokio::time::timeout(
        Duration::from_secs(1),
        registry.acquire_worker_resources_queued_bounded(
            "bf",
            "org/small",
            StepResourceDemand {
                vcpus: 1,
                memory_mb: 512,
                ..Default::default()
            },
            Duration::from_secs(5),
            Some(Duration::from_secs(3)),
        ),
    )
    .await
    .expect("smaller waiter must backfill on non-reserved worker")
    .unwrap();
    // Least-loaded tie breaks by worker_id ("worker-a"), so backfill lands on "worker-b".
    assert_eq!(backfill_lease.worker_id, "worker-b");

    // Free the reserved worker ("worker-a"): oversized head waiter proceeds immediately without starvation.
    if holder_1.worker_id == "worker-a" {
        drop(holder_1);
    } else {
        drop(holder_2);
    }
    let head_lease = tokio::time::timeout(Duration::from_secs(1), head_task)
        .await
        .expect("oversized head waiter must acquire reserved worker once idle")
        .unwrap();
    assert_eq!(head_lease.worker_id, "worker-a");
}

#[test]
fn issue_226_compute_effective_slots_covers_all_pressure_boundaries() {
    assert_eq!(compute_effective_slots(0, 4, None), 1);
    assert_eq!(compute_effective_slots(4, 4, None), 4);
    assert_eq!(
        compute_effective_slots(
            1,
            4,
            Some(&WorkerPressureSnapshot {
                psi_cpu_some_avg10: 99.0,
                ..Default::default()
            })
        ),
        0
    );
    assert_eq!(
        compute_effective_slots(
            1,
            4,
            Some(&WorkerPressureSnapshot {
                psi_cpu_some_avg10: 50.0,
                ..Default::default()
            })
        ),
        1
    );

    let base = WorkerPressureSnapshot {
        mem_available_bytes: 500,
        mem_total_bytes: 1000,
        disk_available_bytes: 500,
        disk_total_bytes: 1000,
        disk_used_ratio: 0.5,
        ..Default::default()
    };
    assert_eq!(compute_effective_slots(4, 4, Some(&base)), 4);

    // NaN/negative/infinite floats sanitize to 0.0.
    let bad = WorkerPressureSnapshot::from_proto(&pb::WorkerPressureTelemetry {
        psi_cpu_some_avg10: f64::NAN,
        psi_io_some_avg10: -5.0,
        psi_memory_some_avg10: f64::INFINITY,
        load_avg_1m: f64::NEG_INFINITY,
        mem_available_bytes: 0,
        mem_total_bytes: 0,
        disk_available_bytes: 0,
        disk_total_bytes: 0,
        cargo_target_bytes: 123,
        host_vcpus: 0,
    });
    assert_eq!(bad.psi_cpu_some_avg10, 0.0);
    assert_eq!(bad.psi_io_some_avg10, 0.0);
    assert_eq!(bad.psi_memory_some_avg10, 0.0);
    assert_eq!(bad.load_avg_1m, 0.0);
    assert_eq!(bad.disk_used_ratio, 0.0);
    assert_eq!(bad.cargo_target_bytes, 123);
    assert_eq!(compute_effective_slots(4, 0, Some(&bad)), 4);
    assert_eq!(
        compute_effective_slots(
            4,
            0,
            Some(&WorkerPressureSnapshot {
                load_avg_1m: 10.0,
                ..Default::default()
            })
        ),
        4
    );
    let disk_sample = WorkerPressureSnapshot::from_proto(&pb::WorkerPressureTelemetry {
        disk_available_bytes: 100,
        disk_total_bytes: 1000,
        ..Default::default()
    });
    assert_eq!(disk_sample.disk_used_ratio, 0.9);
    assert_eq!(
        WorkerRegistry::worker_load_milli(&WorkerInfo {
            worker_id: "w-load".into(),
            endpoint: "http://127.0.0.1:50052".into(),
            pool: "warm".into(),
            backend: "local".into(),
            max_slots: 4,
            effective_slots: 2,
            in_flight: 1,
            reported_active_slots: 0,
            capacity_vcpus: 4,
            used_vcpus: 0,
            capacity_memory_mb: 4096,
            used_memory_mb: 0,
            l1_cached_blobs: 0,
            pressure: None,
            pressure_tier: PressureTier::Normal,
            last_seen_unix_ms: 0,
            peer_identity: None,
        }),
        512
    );

    // Moderate thresholds (just below vs exact).
    assert_eq!(
        compute_effective_slots(
            4,
            4,
            Some(&WorkerPressureSnapshot {
                psi_cpu_some_avg10: 19.9,
                ..base.clone()
            })
        ),
        4
    );
    for moderate in [
        WorkerPressureSnapshot {
            psi_cpu_some_avg10: 20.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            psi_io_some_avg10: 15.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            psi_memory_some_avg10: 10.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            load_avg_1m: 4.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            mem_available_bytes: 200,
            mem_total_bytes: 1000,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            disk_available_bytes: 150,
            disk_total_bytes: 1000,
            disk_used_ratio: 0.85,
            ..base.clone()
        },
    ] {
        assert_eq!(
            compute_effective_slots(6, 4, Some(&moderate)),
            3,
            "expected moderate throttle on {moderate:?}"
        );
    }
    assert_eq!(
        compute_effective_slots(
            4,
            4,
            Some(&WorkerPressureSnapshot {
                mem_available_bytes: 201,
                mem_total_bytes: 1000,
                ..base.clone()
            })
        ),
        4
    );
    assert_eq!(
        compute_effective_slots(
            4,
            4,
            Some(&WorkerPressureSnapshot {
                disk_used_ratio: 0.84,
                ..base.clone()
            })
        ),
        4
    );

    // Severe thresholds (exact).
    for severe in [
        WorkerPressureSnapshot {
            psi_cpu_some_avg10: 40.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            psi_io_some_avg10: 30.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            psi_memory_some_avg10: 25.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            load_avg_1m: 6.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            mem_available_bytes: 100,
            mem_total_bytes: 1000,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            disk_available_bytes: 100,
            disk_total_bytes: 1000,
            disk_used_ratio: 0.90,
            ..base.clone()
        },
    ] {
        assert_eq!(
            compute_effective_slots(6, 4, Some(&severe)),
            1,
            "expected severe throttle on {severe:?}"
        );
    }

    // Critical shed-to-zero thresholds (exact) and hysteresis hold vs recover.
    for critical in [
        WorkerPressureSnapshot {
            psi_cpu_some_avg10: 75.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            psi_io_some_avg10: 60.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            psi_memory_some_avg10: 50.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            load_avg_1m: 10.0,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            mem_available_bytes: 50,
            mem_total_bytes: 1000,
            ..base.clone()
        },
        WorkerPressureSnapshot {
            disk_available_bytes: 50,
            disk_total_bytes: 1000,
            disk_used_ratio: 0.95,
            ..base.clone()
        },
    ] {
        assert_eq!(
            compute_effective_slots_with_hysteresis(6, 4, Some(&critical), PressureTier::Normal),
            (0, PressureTier::Critical),
            "expected critical shed-to-zero on {critical:?}"
        );
    }
    assert_eq!(
        compute_effective_slots_with_hysteresis(
            6,
            4,
            Some(&WorkerPressureSnapshot {
                psi_cpu_some_avg10: 65.0,
                ..base.clone()
            }),
            PressureTier::Critical
        ),
        (0, PressureTier::Critical)
    );
    assert_eq!(
        compute_effective_slots_with_hysteresis(
            6,
            4,
            Some(&WorkerPressureSnapshot {
                psi_cpu_some_avg10: 63.0,
                ..base.clone()
            }),
            PressureTier::Critical
        ),
        (1, PressureTier::Severe)
    );
    assert_eq!(
        compute_effective_slots_with_hysteresis(
            6,
            4,
            Some(&WorkerPressureSnapshot {
                psi_cpu_some_avg10: 1.0,
                ..base.clone()
            }),
            PressureTier::Critical
        ),
        (6, PressureTier::Normal)
    );
    // Hysteresis hold & recover across all 6 metrics and all 3 tiers.
    let hold_recover_cases = [
        // Critical (enter -> hold between hold/enter -> recover below hold)
        (
            PressureTier::Critical,
            (0, PressureTier::Critical),
            (1, PressureTier::Severe),
            WorkerPressureSnapshot {
                psi_cpu_some_avg10: 65.0,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                psi_cpu_some_avg10: 63.0,
                ..base.clone()
            },
        ),
        (
            PressureTier::Critical,
            (0, PressureTier::Critical),
            (1, PressureTier::Severe),
            WorkerPressureSnapshot {
                psi_io_some_avg10: 52.0,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                psi_io_some_avg10: 50.0,
                ..base.clone()
            },
        ),
        (
            PressureTier::Critical,
            (0, PressureTier::Critical),
            (1, PressureTier::Severe),
            WorkerPressureSnapshot {
                psi_memory_some_avg10: 43.0,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                psi_memory_some_avg10: 42.0,
                ..base.clone()
            },
        ),
        (
            PressureTier::Critical,
            (0, PressureTier::Critical),
            (1, PressureTier::Severe),
            WorkerPressureSnapshot {
                load_avg_1m: 8.6,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                load_avg_1m: 8.4,
                ..base.clone()
            },
        ),
        (
            PressureTier::Critical,
            (0, PressureTier::Critical),
            (1, PressureTier::Severe),
            WorkerPressureSnapshot {
                mem_available_bytes: 80,
                mem_total_bytes: 1000,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                mem_available_bytes: 81,
                mem_total_bytes: 1000,
                ..base.clone()
            },
        ),
        (
            PressureTier::Critical,
            (0, PressureTier::Critical),
            (1, PressureTier::Severe),
            WorkerPressureSnapshot {
                disk_total_bytes: 1000,
                disk_used_ratio: 0.93,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                disk_total_bytes: 1000,
                disk_used_ratio: 0.929,
                ..base.clone()
            },
        ),
        // Severe
        (
            PressureTier::Severe,
            (1, PressureTier::Severe),
            (3, PressureTier::Moderate),
            WorkerPressureSnapshot {
                psi_cpu_some_avg10: 35.0,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                psi_cpu_some_avg10: 33.9,
                ..base.clone()
            },
        ),
        (
            PressureTier::Severe,
            (1, PressureTier::Severe),
            (3, PressureTier::Moderate),
            WorkerPressureSnapshot {
                psi_io_some_avg10: 26.0,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                psi_io_some_avg10: 25.4,
                ..base.clone()
            },
        ),
        (
            PressureTier::Severe,
            (1, PressureTier::Severe),
            (3, PressureTier::Moderate),
            WorkerPressureSnapshot {
                psi_memory_some_avg10: 22.0,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                psi_memory_some_avg10: 21.2,
                ..base.clone()
            },
        ),
        (
            PressureTier::Severe,
            (1, PressureTier::Severe),
            (3, PressureTier::Moderate),
            WorkerPressureSnapshot {
                load_avg_1m: 5.2,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                load_avg_1m: 5.0,
                ..base.clone()
            },
        ),
        (
            PressureTier::Severe,
            (1, PressureTier::Severe),
            (3, PressureTier::Moderate),
            WorkerPressureSnapshot {
                mem_available_bytes: 130,
                mem_total_bytes: 1000,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                mem_available_bytes: 131,
                mem_total_bytes: 1000,
                ..base.clone()
            },
        ),
        (
            PressureTier::Severe,
            (1, PressureTier::Severe),
            (3, PressureTier::Moderate),
            WorkerPressureSnapshot {
                disk_total_bytes: 1000,
                disk_used_ratio: 0.88,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                disk_total_bytes: 1000,
                disk_used_ratio: 0.879,
                ..base.clone()
            },
        ),
        // Moderate
        (
            PressureTier::Moderate,
            (3, PressureTier::Moderate),
            (6, PressureTier::Normal),
            WorkerPressureSnapshot {
                psi_cpu_some_avg10: 18.0,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                psi_cpu_some_avg10: 16.9,
                ..base.clone()
            },
        ),
        (
            PressureTier::Moderate,
            (3, PressureTier::Moderate),
            (6, PressureTier::Normal),
            WorkerPressureSnapshot {
                psi_io_some_avg10: 13.0,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                psi_io_some_avg10: 12.7,
                ..base.clone()
            },
        ),
        (
            PressureTier::Moderate,
            (3, PressureTier::Moderate),
            (6, PressureTier::Normal),
            WorkerPressureSnapshot {
                psi_memory_some_avg10: 9.0,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                psi_memory_some_avg10: 8.4,
                ..base.clone()
            },
        ),
        (
            PressureTier::Moderate,
            (3, PressureTier::Moderate),
            (6, PressureTier::Normal),
            WorkerPressureSnapshot {
                load_avg_1m: 3.5,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                load_avg_1m: 3.3,
                ..base.clone()
            },
        ),
        (
            PressureTier::Moderate,
            (3, PressureTier::Moderate),
            (6, PressureTier::Normal),
            WorkerPressureSnapshot {
                mem_available_bytes: 230,
                mem_total_bytes: 1000,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                mem_available_bytes: 231,
                mem_total_bytes: 1000,
                ..base.clone()
            },
        ),
        (
            PressureTier::Moderate,
            (3, PressureTier::Moderate),
            (6, PressureTier::Normal),
            WorkerPressureSnapshot {
                disk_total_bytes: 1000,
                disk_used_ratio: 0.82,
                ..base.clone()
            },
            WorkerPressureSnapshot {
                disk_total_bytes: 1000,
                disk_used_ratio: 0.819,
                ..base.clone()
            },
        ),
    ];
    for (prev, expected_hold, expected_recover, hold_snap, recover_snap) in hold_recover_cases {
        assert_eq!(
            compute_effective_slots_with_hysteresis(6, 4, Some(&hold_snap), prev),
            expected_hold,
            "expected hold on prev={prev:?} snap={hold_snap:?}"
        );
        assert_eq!(
            compute_effective_slots_with_hysteresis(6, 4, Some(&recover_snap), prev),
            expected_recover,
            "expected recover on prev={prev:?} snap={recover_snap:?}"
        );
    }
    // disk_total_bytes == 0 must ignore disk_used_ratio even at 1.0.
    assert_eq!(
        compute_effective_slots_with_hysteresis(
            6,
            4,
            Some(&WorkerPressureSnapshot {
                disk_total_bytes: 0,
                disk_used_ratio: 1.0,
                ..base.clone()
            }),
            PressureTier::Normal
        ),
        (6, PressureTier::Normal)
    );
    // None pressure returns full capacity and Normal tier.
    assert_eq!(
        compute_effective_slots_with_hysteresis(6, 4, None, PressureTier::Critical),
        (6, PressureTier::Normal)
    );
}

#[tokio::test]
async fn issue_304_registry_skips_critically_pressured_zero_slot_worker() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    for (id, port) in [("w-crit", 55301), ("w-ok", 55302)] {
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: id.into(),
            endpoint: format!("http://127.0.0.1:{port}"),
            pool: "warm".into(),
            backend: "local".into(),
            max_slots: 4,
            capacity_vcpus: 4,
            capacity_memory_mb: 8192,
            boot_nonce: "n1".into(),
        });
    }
    assert!(registry.heartbeat(&pb::HeartbeatRequest {
        worker_id: "w-crit".into(),
        active_slots: 0,
        l1_cached_blobs: 0,
        pressure: Some(pb::WorkerPressureTelemetry {
            psi_cpu_some_avg10: 85.0,
            psi_io_some_avg10: 0.0,
            psi_memory_some_avg10: 0.0,
            load_avg_1m: 1.0,
            mem_available_bytes: 4096,
            mem_total_bytes: 8192,
            disk_available_bytes: 500,
            disk_total_bytes: 1000,
            cargo_target_bytes: 0,
            host_vcpus: 0,
        }),
    }));
    let snap = registry.snapshot();
    let crit = snap
        .workers
        .iter()
        .find(|w| w.worker_id == "w-crit")
        .unwrap();
    assert_eq!(crit.effective_slots, 0);
    for repo in ["org/a", "org/b", "org/c", "org/d"] {
        let lease = registry
            .acquire_worker_slot("warm", repo, Duration::from_millis(100))
            .await
            .unwrap();
        assert_eq!(lease.worker_id, "w-ok");
    }
}

#[test]
fn issue_330_load_ratio_uses_host_vcpus_for_cgroup_workers() {
    let snap = WorkerPressureSnapshot::from_proto(&pb::WorkerPressureTelemetry {
        host_vcpus: 32,
        ..Default::default()
    });
    assert_eq!(snap.host_vcpus, 32);

    let check = |max_slots: u32, cap: u32, host: u32, load: f64| {
        compute_effective_slots_with_hysteresis(
            max_slots,
            cap,
            Some(&WorkerPressureSnapshot {
                load_avg_1m: load,
                host_vcpus: host,
                ..Default::default()
            }),
            PressureTier::Normal,
        )
    };
    assert_eq!(check(2, 8, 32, 25.0), (2, PressureTier::Normal));
    assert_eq!(check(2, 8, 32, 32.0), (1, PressureTier::Moderate));
    assert_eq!(check(2, 8, 32, 48.0), (1, PressureTier::Severe));
    assert_eq!(check(2, 8, 32, 79.9), (1, PressureTier::Severe));
    assert_eq!(check(2, 8, 32, 80.0), (0, PressureTier::Critical));

    assert_eq!(check(4, 4, 0, 10.0), (0, PressureTier::Critical));
    assert_eq!(check(4, 0, 4, 10.0), (0, PressureTier::Critical));
    assert_eq!(check(4, 0, 0, 10.0), (4, PressureTier::Normal));
    assert_eq!(check(4, 8, 4, 10.0), (2, PressureTier::Moderate));
}

#[tokio::test]
async fn issue_226_worker_heartbeat_pressure_throttles_and_wakes_waiter_on_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-psi".into(),
        endpoint: "http://127.0.0.1:55222".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 4,
        capacity_vcpus: 4,
        capacity_memory_mb: 8192,
        boot_nonce: "n1".into(),
    });
    assert_eq!(registry.snapshot().effective_slots, 4);

    let lease1 = registry
        .acquire_worker_slot("warm", "org/a", Duration::from_millis(100))
        .await
        .unwrap();
    assert!(registry.heartbeat(&pb::HeartbeatRequest {
        worker_id: "w-psi".into(),
        active_slots: 1,
        l1_cached_blobs: 7,
        pressure: Some(pb::WorkerPressureTelemetry {
            psi_cpu_some_avg10: 45.0,
            psi_io_some_avg10: 5.0,
            psi_memory_some_avg10: 2.0,
            load_avg_1m: 1.0,
            mem_available_bytes: 4096,
            mem_total_bytes: 8192,
            disk_available_bytes: 500,
            disk_total_bytes: 1000,
            cargo_target_bytes: 2048,
            host_vcpus: 0,
        }),
    }));
    let snap = registry.snapshot();
    assert_eq!(snap.effective_slots, 1);
    assert_eq!(snap.workers[0].effective_slots, 1);
    assert_eq!(
        snap.workers[0]
            .pressure
            .as_ref()
            .unwrap()
            .cargo_target_bytes,
        2048
    );

    // Second slot must stay queued while pressure throttles effective_slots to 1.
    let reg_c = registry.clone();
    let waiter = tokio::spawn(async move {
        reg_c
            .acquire_worker_resources_queued_bounded(
                "warm",
                "org/b",
                StepResourceDemand::default(),
                Duration::from_millis(500),
                Some(Duration::from_secs(2)),
            )
            .await
            .unwrap()
    });
    tokio::time::timeout(
        Duration::from_secs(1),
        super::tests::wait_for_queued_steps(&registry, 1),
    )
    .await
    .expect("waiter must enter queue while throttled");

    // Recover pressure: queued waiter wakes immediately even while lease1 is still held.
    assert!(registry.heartbeat(&pb::HeartbeatRequest {
        worker_id: "w-psi".into(),
        active_slots: 1,
        l1_cached_blobs: 7,
        pressure: Some(pb::WorkerPressureTelemetry {
            psi_cpu_some_avg10: 1.0,
            psi_io_some_avg10: 0.5,
            psi_memory_some_avg10: 0.0,
            load_avg_1m: 0.5,
            mem_available_bytes: 6000,
            mem_total_bytes: 8192,
            disk_available_bytes: 700,
            disk_total_bytes: 1000,
            cargo_target_bytes: 1024,
            host_vcpus: 0,
        }),
    }));
    let lease2 = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("waiter must wake immediately when pressure eases")
        .unwrap();
    assert_eq!(lease2.worker_id, "w-psi");
    assert_eq!(registry.snapshot().effective_slots, 4);
    drop(lease2);
    drop(lease1);
}

#[tokio::test]
async fn wave_b4_registry_preserves_pressure_respects_active_slots_suppresses_herd_and_debounces_eviction()
 {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    // 1. Pressure & effective_slots preserved across same boot_nonce re-registration,
    //    reset across boot_nonce rotation.
    let reg_n1 = pb::RegisterWorkerRequest {
        worker_id: "w-reg".into(),
        endpoint: "http://127.0.0.1:55331".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 4,
        capacity_vcpus: 4,
        capacity_memory_mb: 8192,
        boot_nonce: "n1".into(),
    };
    registry.register_worker(&reg_n1);
    let severe_pressure = pb::WorkerPressureTelemetry {
        psi_cpu_some_avg10: 55.0,
        psi_io_some_avg10: 0.0,
        psi_memory_some_avg10: 0.0,
        load_avg_1m: 1.0,
        mem_available_bytes: 4096,
        mem_total_bytes: 8192,
        disk_available_bytes: 500,
        disk_total_bytes: 1000,
        cargo_target_bytes: 100,
        host_vcpus: 0,
    };
    assert!(registry.heartbeat(&pb::HeartbeatRequest {
        worker_id: "w-reg".into(),
        active_slots: 0,
        l1_cached_blobs: 5,
        pressure: Some(severe_pressure),
    }));
    assert_eq!(registry.snapshot().workers[0].effective_slots, 1);

    // Same boot_nonce preserves pressure and effective_slots == 1.
    registry.register_worker(&reg_n1);
    assert_eq!(registry.snapshot().workers[0].effective_slots, 1);
    assert!(registry.snapshot().workers[0].pressure.is_some());

    // Different boot_nonce resets pressure and effective_slots == 4.
    registry.register_worker(&pb::RegisterWorkerRequest {
        boot_nonce: "n2".into(),
        ..reg_n1.clone()
    });
    assert_eq!(registry.snapshot().workers[0].effective_slots, 4);
    assert!(registry.snapshot().workers[0].pressure.is_none());

    // 2. Heartbeat active_slots saturation & no thundering-herd notify on steady state.
    assert!(registry.heartbeat(&pb::HeartbeatRequest {
        worker_id: "w-reg".into(),
        active_slots: 4,
        l1_cached_blobs: 5,
        pressure: None,
    }));
    assert!(
        registry
            .try_reserve_resources("warm", "org/a", StepResourceDemand::default())
            .is_none(),
        "worker reporting active_slots == effective_slots must not accept new reservations"
    );
    // Oversized step must also NOT treat reported_active_slots > 0 as idle.
    assert!(
        registry
            .try_reserve_resources(
                "warm",
                "org/a",
                StepResourceDemand {
                    vcpus: 16,
                    memory_mb: 16384,
                    ..Default::default()
                },
            )
            .is_none()
    );

    let notified_steady = registry.slot_notify.notified();
    tokio::pin!(notified_steady);
    notified_steady.as_mut().enable();
    assert!(registry.heartbeat(&pb::HeartbeatRequest {
        worker_id: "w-reg".into(),
        active_slots: 4,
        l1_cached_blobs: 6,
        pressure: None,
    }));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut notified_steady)
            .await
            .is_err(),
        "steady-state heartbeat must not trigger slot_notify thundering herd"
    );

    // Same-capacity re-registration must also suppress slot_notify.
    let notified_rereg = registry.slot_notify.notified();
    tokio::pin!(notified_rereg);
    notified_rereg.as_mut().enable();
    registry.register_worker(&pb::RegisterWorkerRequest {
        boot_nonce: "n2".into(),
        ..reg_n1.clone()
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut notified_rereg)
            .await
            .is_err(),
        "same-capacity re-registration must not trigger slot_notify thundering herd"
    );

    // Dropping active_slots 4 -> 3 wakes waiter immediately and allows reservation.
    let notified_drop = registry.slot_notify.notified();
    tokio::pin!(notified_drop);
    notified_drop.as_mut().enable();
    assert!(registry.heartbeat(&pb::HeartbeatRequest {
        worker_id: "w-reg".into(),
        active_slots: 3,
        l1_cached_blobs: 6,
        pressure: None,
    }));
    tokio::time::timeout(Duration::from_millis(200), &mut notified_drop)
        .await
        .expect("reducing active_slots must wake slot_notify immediately");

    // Same-pool, same-capacity re-registration while available > 0 must NOT wake slot_notify
    // (kills `w.pool == pool` -> `!=` in WorkerRegistry::register_worker).
    let notified_same_pool = registry.slot_notify.notified();
    tokio::pin!(notified_same_pool);
    notified_same_pool.as_mut().enable();
    registry.register_worker(&pb::RegisterWorkerRequest {
        boot_nonce: "n2".into(),
        ..reg_n1.clone()
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut notified_same_pool)
            .await
            .is_err(),
        "same-pool same-capacity re-registration with available > 0 must suppress slot_notify"
    );

    let lease_ok = registry
        .try_reserve_resources("warm", "org/a", StepResourceDemand::default())
        .expect("reservation must succeed once active_slots drops below effective_slots");
    let gen_cur = lease_ok.generation;
    drop(lease_ok);

    // 3. Consecutive transport failure debounce & reset.
    assert!(!registry.record_worker_transport_failure("unknown", 1));
    assert!(!registry.record_worker_transport_failure("w-reg", gen_cur + 99));
    assert!(!registry.record_worker_transport_failure("w-reg", gen_cur));
    assert!(!registry.record_worker_transport_failure("w-reg", gen_cur));
    assert_eq!(registry.active_worker_count("warm"), 1);
    registry.reset_worker_transport_failures("w-reg", gen_cur);
    assert!(!registry.record_worker_transport_failure("w-reg", gen_cur));
    assert!(!registry.record_worker_transport_failure("w-reg", gen_cur));
    assert_eq!(registry.active_worker_count("warm"), 1);
    let topo_before = registry.topology_version();
    assert!(registry.record_worker_transport_failure("w-reg", gen_cur));
    assert_eq!(registry.active_worker_count("warm"), 0);
    assert!(registry.topology_version() > topo_before);

    // 4. End-to-end RemoteWorkerPoolRunner debounce: 1 transient Unavailable fails over
    //    without evicting w-glitch; 3 consecutive Unavailable failures evict w-glitch.
    struct TransientSvc {
        always_unavailable: bool,
        hits: Arc<AtomicUsize>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for TransientSvc {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "t".into(),
                backend: "mock".into(),
                ready: !self.always_unavailable,
                kernel_release: String::new(),
                max_slots: 0,
            }))
        }
        async fn execute_remote_step(
            &self,
            _req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            if self.always_unavailable {
                Err(Status::unavailable("transient connection reset"))
            } else {
                Ok(Response::new(pb::ExecuteRemoteStepResponse {
                    exit_code: 0,
                    stdout: b"ok".to_vec(),
                    stderr: Vec::new(),
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "mock".into(),
                    worker_id: "w-peer".into(),
                    output_files: Vec::new(),
                    output_blobs: Vec::new(),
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
    }
    let spawn_svc = |always_unavailable: bool| {
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ep = format!("http://{}", listener.local_addr().unwrap());
            let svc = pb::worker_node_service_server::WorkerNodeServiceServer::new(TransientSvc {
                always_unavailable,
                hits: h,
            });
            tokio::spawn(async move {
                let _ = tonic::transport::Server::builder()
                    .add_service(svc)
                    .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                    .await;
            });
            (ep, hits)
        }
    };

    let (ep_glitch, _) = spawn_svc(true).await;
    let (ep_peer, hits_peer) = spawn_svc(false).await;
    let reg2 = Arc::new(WorkerRegistry::new(
        CasStore::open(dir.path().join("cas2")).await.unwrap(),
        30_000,
    ));
    reg2.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-glitch".into(),
        endpoint: ep_glitch,
        pool: "debounce".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "g1".into(),
    });
    reg2.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-peer".into(),
        endpoint: ep_peer,
        pool: "debounce".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "p1".into(),
    });
    let runner = RemoteWorkerPoolRunner::new(reg2.clone(), "debounce", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_millis(500))
        .with_queue_timeout(Duration::from_secs(3));
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let step = super::tests::mk_test_step("check", vec!["echo", "ok"]);
    let ring = ConsistentHashRing::rebuild(&["w-glitch".to_string(), "w-peer".to_string()]);
    let routed_repo = (0..10_000)
        .map(|i| format!("org/route-{i}"))
        .find(|c| ring.preference_order(c).first().map(String::as_str) == Some("w-glitch"))
        .unwrap();
    let ctx = StepDispatchContext {
        repo_id: routed_repo,
        ..StepDispatchContext::default()
    };

    // Call 1: fails over to w-peer, w-glitch stays registered (1/3 failures).
    let out = runner
        .execute_step_with_context(&ws, &step, &ctx)
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(hits_peer.load(Ordering::SeqCst), 1);
    assert_eq!(reg2.active_worker_count("debounce"), 2);

    // Call 2: 2/3 failures, w-glitch still registered.
    let out2 = runner
        .execute_step_with_context(&ws, &step, &ctx)
        .await
        .unwrap();
    assert_eq!(out2.exit_code, 0);
    assert_eq!(reg2.active_worker_count("debounce"), 2);

    // Call 3: 3/3 consecutive failures, w-glitch evicted.
    let out3 = runner
        .execute_step_with_context(&ws, &step, &ctx)
        .await
        .unwrap();
    assert_eq!(out3.exit_code, 0);
    assert_eq!(reg2.active_worker_count("debounce"), 1);

    // 5. Additional mutant killers: register_worker capacity bump notify,
    //    has_other_active_worker matrix, try_reserve_fast_path, bounded/queued
    //    deadlines, and single-worker pool non-exclusion on transient retry.
    use std::collections::HashSet;
    let empty_set = HashSet::new();
    assert!(!reg2.has_other_active_worker("empty-pool", &empty_set));
    assert!(!reg2.has_other_active_worker("debounce", &HashSet::from(["w-peer".to_string()])));
    assert!(!reg2.has_other_active_worker("other-pool", &empty_set));
    assert!(reg2.has_other_active_worker("*", &empty_set));
    assert!(reg2.has_other_active_worker("debounce", &empty_set));

    let fast_lease = reg2.try_reserve_fast_path(
        "debounce",
        "org/fast",
        StepResourceDemand::default(),
        &empty_set,
    );
    assert!(fast_lease.is_some());
    drop(fast_lease);

    // Re-registering w-peer with increased max_slots (1 -> 2) wakes slot_notify immediately.
    let notified_bump = reg2.slot_notify.notified();
    tokio::pin!(notified_bump);
    notified_bump.as_mut().enable();
    reg2.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-peer".into(),
        endpoint: "http://127.0.0.1:55999".into(),
        pool: "debounce".into(),
        backend: "mock".into(),
        max_slots: 2,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "p1".into(),
    });
    tokio::time::timeout(Duration::from_millis(200), &mut notified_bump)
        .await
        .expect("increasing max_slots on re-register must wake slot_notify");

    // Single-worker pool must NOT exclude its sole worker on retry after 1 transient Unavailable.
    struct FlakyOnceSvc {
        calls: Arc<AtomicUsize>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for FlakyOnceSvc {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "solo".into(),
                backend: "mock".into(),
                ready: false,
                kernel_release: String::new(),
                max_slots: 0,
            }))
        }
        async fn execute_remote_step(
            &self,
            _req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Err(Status::unavailable("one-time blip"))
            } else {
                Ok(Response::new(pb::ExecuteRemoteStepResponse {
                    exit_code: 0,
                    stdout: b"solo-ok".to_vec(),
                    stderr: Vec::new(),
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "mock".into(),
                    worker_id: "w-solo".into(),
                    output_files: Vec::new(),
                    output_blobs: Vec::new(),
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
    }
    let solo_calls = Arc::new(AtomicUsize::new(0));
    let solo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let solo_ep = format!("http://{}", solo_listener.local_addr().unwrap());
    let solo_svc = pb::worker_node_service_server::WorkerNodeServiceServer::new(FlakyOnceSvc {
        calls: solo_calls.clone(),
    });
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(solo_svc)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(
                solo_listener,
            ))
            .await;
    });
    reg2.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-solo".into(),
        endpoint: solo_ep,
        pool: "solo".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "solo1".into(),
    });
    let solo_runner = RemoteWorkerPoolRunner::new(reg2.clone(), "solo", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_millis(300))
        .with_queue_timeout(Duration::from_millis(300));
    let solo_out = solo_runner
        .execute_step_with_context(&ws, &step, &StepDispatchContext::default())
        .await
        .unwrap();
    assert_eq!(solo_out.exit_code, 0);
    assert_eq!(solo_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn pr_r1_l1_pin_boot_nonce_heartbeat_fifo_drain_and_pool_b_guards() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();

    // 1. L1CasStore::pin_digests triple-pin protects pinned blobs until all guards drop.
    let digest = cas.put_blob(b"pin-protected-bytes").await.unwrap();
    let l1 = Arc::new(L1CasStore::open(dir.path().join("l1")).unwrap());
    l1.put_verified(&digest, b"pin-protected-bytes").unwrap();
    let pin_g1 = l1.pin_digests(std::slice::from_ref(&digest));
    let pin_g2 = l1.pin_digests(std::slice::from_ref(&digest));
    let pin_g3 = l1.pin_digests(std::slice::from_ref(&digest));
    drop(pin_g1);
    assert_eq!(l1.evict_lru_to_limit(1).entries_removed, 0);
    drop(pin_g2);
    assert_eq!(l1.evict_lru_to_limit(1).entries_removed, 0);
    assert_eq!(l1.blob_count(), 1);
    drop(pin_g3);
    let rep_unpinned = l1.evict_lru_to_limit(1);
    assert_eq!(rep_unpinned.entries_removed, 1);
    assert_eq!(l1.blob_count(), 0);

    // retry_jitter_ms progression, bounded jitter, and cap.
    assert!((50..=75).contains(&remote_runner::retry_jitter_ms(0)));
    assert!((75..=100).contains(&remote_runner::retry_jitter_ms(1)));
    assert!((100..=125).contains(&remote_runner::retry_jitter_ms(2)));
    assert!((150..=175).contains(&remote_runner::retry_jitter_ms(5)));

    // register_worker boot_nonce rotation prunes ONLY (worker_id, prev_gen) leases.
    let reg_rot = Arc::new(WorkerRegistry::new(cas.clone(), 30_000));
    reg_rot.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-rot-a".into(),
        endpoint: "http://127.0.0.1:53031".into(),
        pool: "p-rot".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "a1".into(),
    });
    reg_rot.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-rot-b".into(),
        endpoint: "http://127.0.0.1:53032".into(),
        pool: "p-rot".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "b1".into(),
    });
    {
        let mut st = reg_rot.state.lock().unwrap();
        let gen_a = st.worker_generations.get("w-rot-a").unwrap().generation;
        let gen_b = st.worker_generations.get("w-rot-b").unwrap().generation;
        st.active_leases.insert(
            101,
            registry::ActiveLease {
                worker_id: "w-rot-a".into(),
                generation: gen_a,
                vcpus: 1,
                memory_mb: 128,
            },
        );
        st.active_leases.insert(
            102,
            registry::ActiveLease {
                worker_id: "w-rot-a".into(),
                generation: 999_999,
                vcpus: 1,
                memory_mb: 128,
            },
        );
        st.active_leases.insert(
            103,
            registry::ActiveLease {
                worker_id: "w-rot-b".into(),
                generation: gen_b,
                vcpus: 1,
                memory_mb: 128,
            },
        );
    }
    reg_rot.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-rot-a".into(),
        endpoint: "http://127.0.0.1:53031".into(),
        pool: "p-rot".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "a2".into(),
    });
    {
        let st = reg_rot.state.lock().unwrap();
        assert!(!st.active_leases.contains_key(&101));
        assert!(st.active_leases.contains_key(&102));
        assert!(st.active_leases.contains_key(&103));
    }

    // 2. Empty boot_nonce must NOT preserve generation/in-flight across TTL re-registration.
    let reg = Arc::new(WorkerRegistry::new(cas.clone(), 1_000));
    let req_empty = pb::RegisterWorkerRequest {
        worker_id: "w-empty".into(),
        endpoint: "http://127.0.0.1:53011".into(),
        pool: "p-empty".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: String::new(),
    };
    reg.register_worker(&req_empty);
    let held = reg
        .acquire_worker_slot("p-empty", "org/repo", Duration::from_millis(100))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    reg.register_worker(&req_empty);
    assert_eq!(reg.snapshot().workers[0].in_flight, 0);
    drop(held);

    // 3. Healthy heartbeat resets consecutive_transport_failures to 0.
    let reg_hb = Arc::new(WorkerRegistry::new(cas.clone(), 30_000));
    let req_hb = pb::RegisterWorkerRequest {
        worker_id: "w-hb".into(),
        endpoint: "http://127.0.0.1:53012".into(),
        pool: "p-hb".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "hb-1".into(),
    };
    reg_hb.register_worker(&req_hb);
    let hb_gen = reg_hb
        .state
        .lock()
        .unwrap()
        .worker_generations
        .get("w-hb")
        .unwrap()
        .generation;
    assert!(!reg_hb.record_worker_transport_failure("w-hb", hb_gen));
    assert!(reg_hb.heartbeat(&pb::HeartbeatRequest {
        worker_id: "w-hb".into(),
        active_slots: 0,
        l1_cached_blobs: 0,
        pressure: None,
    }));
    assert!(
        !reg_hb.record_worker_transport_failure("w-hb", hb_gen),
        "heartbeat must reset consecutive_transport_failures"
    );
    assert_eq!(reg_hb.active_worker_count("p-hb"), 1);

    // 4. FIFO backfill lets waiter B run on w1 excluded by head waiter A while preserving w2 for A.
    let reg_bf = Arc::new(WorkerRegistry::new(cas.clone(), 30_000));
    for (wid, port) in [("w1", 53021), ("w2", 53022)] {
        reg_bf.register_worker(&pb::RegisterWorkerRequest {
            worker_id: wid.into(),
            endpoint: format!("http://127.0.0.1:{port}"),
            pool: "p-bf".into(),
            backend: "local_isolated".into(),
            max_slots: 1,
            capacity_vcpus: 2,
            capacity_memory_mb: 1024,
            boot_nonce: wid.into(),
        });
    }
    let mut ex_w1 = std::collections::HashSet::new();
    ex_w1.insert("w1".to_string());
    let hold_w2 = reg_bf
        .acquire_worker_resources_queued_bounded_excluding(
            "p-bf",
            "org/repo",
            StepResourceDemand::default(),
            Duration::from_secs(2),
            Some(Duration::from_secs(2)),
            &ex_w1,
        )
        .await
        .unwrap();
    assert_eq!(hold_w2.worker_id, "w2");

    let reg_a = reg_bf.clone();
    let ex_a = ex_w1.clone();
    let waiter_a = tokio::spawn(async move {
        reg_a
            .acquire_worker_resources_queued_bounded_excluding(
                "p-bf",
                "org/repo",
                StepResourceDemand::default(),
                Duration::from_secs(2),
                Some(Duration::from_secs(2)),
                &ex_a,
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let lease_b = tokio::time::timeout(
        Duration::from_millis(500),
        reg_bf.acquire_worker_resources_queued_bounded(
            "p-bf",
            "org/repo",
            StepResourceDemand::default(),
            Duration::from_secs(2),
            Some(Duration::from_secs(2)),
        ),
    )
    .await
    .expect("waiter B must backfill onto head-excluded w1")
    .unwrap();
    assert_eq!(lease_b.worker_id, "w1");
    drop(hold_w2);
    let lease_a = tokio::time::timeout(Duration::from_millis(500), waiter_a)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease_a.worker_id, "w2");
    drop(lease_a);
    drop(lease_b);

    // 5. WorkerNodeServiceImpl drain wakes waiter blocked on slot_sem with Unavailable;
    //    ActiveSlotCounterGuard notifies slot_released_notify on drop.
    let wsvc = Arc::new(WorkerNodeServiceImpl::new(
        "w-drain".into(),
        Arc::new(LocalIsolatedRunner),
        l1.clone(),
        1,
    ));
    let slot_permit = Arc::clone(&wsvc.slot_sem).acquire_owned().await.unwrap();
    let rel_notified = wsvc.slot_released_notify.notified();
    tokio::pin!(rel_notified);
    rel_notified.as_mut().enable();
    {
        let _g = ActiveSlotCounterGuard::enter_with_release_notify(
            &wsvc.active_slots,
            &wsvc.drain_notify,
            Some(&wsvc.slot_released_notify),
        );
    }
    tokio::time::timeout(Duration::from_millis(200), &mut rel_notified)
        .await
        .expect("ActiveSlotCounterGuard drop must notify slot_released_notify");
    let wsvc_wait = wsvc.clone();
    let step_json =
        serde_json::to_string(&crate::cluster::tests::mk_test_step("d", vec!["true"])).unwrap();
    let drain_waiter = tokio::spawn(async move {
        pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
            wsvc_wait.as_ref(),
            Request::new(pb::ExecuteRemoteStepRequest {
                run_id: "r-drain".into(),
                workspace_token: "ws-drain".into(),
                step_spec_json: step_json,
                ..Default::default()
            }),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    wsvc.start_drain();
    let drain_err = tokio::time::timeout(Duration::from_millis(500), drain_waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(drain_err.code(), tonic::Code::Unavailable);
    drop(slot_permit);

    // 6. WaiterCountGuard::enter_with_notify wakes global_permit_notify ONLY on 1 -> 0.
    let wc = Arc::new(AtomicUsize::new(0));
    let wn = Arc::new(tokio::sync::Notify::new());
    let w1 = WaiterCountGuard::enter_with_notify(Arc::clone(&wc), Arc::clone(&wn));
    let w2 = WaiterCountGuard::enter_with_notify(Arc::clone(&wc), Arc::clone(&wn));
    let wn_fut = wn.notified();
    tokio::pin!(wn_fut);
    wn_fut.as_mut().enable();
    drop(w2);
    assert!(
        tokio::time::timeout(Duration::from_millis(30), &mut wn_fut)
            .await
            .is_err(),
        "2 -> 1 must not wake global_permit_notify"
    );
    drop(w1);
    tokio::time::timeout(Duration::from_millis(200), &mut wn_fut)
        .await
        .expect("1 -> 0 must wake global_permit_notify");

    // 7. reap_orphaned_claims skips an expired claim name currently tracked in run_leases.
    let deleted_claims = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let dc_srv = deleted_claims.clone();
    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
            get(|| async {
                Json(serde_json::json!({
                    "items": [
                        {
                            "metadata": {
                                "name": "sumex-claim-active",
                                "annotations": {
                                    "sumex.dev/created-at-unix-secs": "100",
                                    "sumex.dev/ttl-secs": "10"
                                }
                            }
                        },
                        {
                            "metadata": {
                                "name": "sumex-claim-orphan",
                                "annotations": {
                                    "sumex.dev/created-at-unix-secs": "100",
                                    "sumex.dev/ttl-secs": "10"
                                }
                            }
                        }
                    ]
                }))
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
            axum::routing::delete(
                move |axum::extract::Path(name): axum::extract::Path<String>| {
                    let dc = dc_srv.clone();
                    async move {
                        dc.lock().await.push(name);
                        StatusCode::OK
                    }
                },
            ),
        );
    let k8s_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_l.local_addr().unwrap();
    let k8s_srv = tokio::spawn(async move {
        let _ = axum::serve(k8s_l, k8s_app).await;
    });
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k8s_addr}"),
            namespace: "ci".into(),
            warm_pool: "warm-pool".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(2),
            worker_auth_token: None,
        },
        reg_hb,
    )
    .unwrap();
    let dummy_ch = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let mut active_guard = SandboxClaimGuard::new(
        reqwest::Client::new(),
        runner.claim_item_url("sumex-claim-active"),
        runner.tokens.clone(),
        "sumex-claim-active".into(),
    );
    active_guard.disarm();
    let lease = Arc::new(RunSandboxLease {
        state: std::sync::Mutex::new(RunLeaseInner {
            released: false,
            active: vec![Arc::new(ActiveRunClaim {
                claim_name: "sumex-claim-active".into(),
                sandbox_name: "sb-active".into(),
                client: pb::worker_node_service_client::WorkerNodeServiceClient::new(dummy_ch),
                dispatch_slots: Some(dispatch_slots_for_worker(1)),
                in_flight_steps: Arc::new(AtomicUsize::new(0)),
                draining_for_yield: AtomicBool::new(false),
                evict_when_idle: AtomicBool::new(false),
                in_flight_guard: std::sync::Mutex::new(Some(ClaimsInFlightGuard::enter(Arc::new(
                    AtomicU64::new(0),
                )))),
                guard: std::sync::Mutex::new(Some(active_guard)),
            })],
            pending_claims: 0,
            ..Default::default()
        }),
        notify: tokio::sync::Notify::new(),
    });
    runner
        .run_leases
        .lock()
        .await
        .insert("run-active".into(), lease);
    let reaped = runner.reap_orphaned_claims(2000).await.unwrap();
    assert_eq!(reaped, 1);
    assert_eq!(*deleted_claims.lock().await, vec!["sumex-claim-orphan"]);
    k8s_srv.abort();

    // 8. wait_for_claim_pod_ip retries transient transport error (drop first TCP conn).
    let raw_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_addr = raw_l.local_addr().unwrap();
    let raw_srv = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut n = 0usize;
        while let Ok((mut sock, _)) = raw_l.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            n += 1;
            if n == 1 {
                drop(sock);
                continue;
            }
            let body = r#"{"status":{"conditions":[{"type":"Ready","status":"True"}],"sandbox":{"name":"sb-retry","podIPs":["127.0.0.1"]}}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    let retry_runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{raw_addr}"),
            namespace: "ci".into(),
            warm_pool: "warm-pool".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(3),
            worker_auth_token: None,
        },
        reg_rot.clone(),
    )
    .unwrap();
    let (sb_r, ip_r) = retry_runner
        .wait_for_claim_pod_ip("sumex-claim-retry")
        .await
        .unwrap();
    assert_eq!(sb_r, "sb-retry");
    assert_eq!(ip_r, "127.0.0.1");
    raw_srv.abort();

    // 9. ActiveClaimRpcGuard::drop evicts active claim and schedules DELETE on mid-RPC abort.
    struct HangWorker {
        entered: Arc<tokio::sync::Notify>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for HangWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "hang".into(),
                backend: "mock".into(),
                kernel_release: "test".into(),
                ready: true,
                max_slots: 1,
            }))
        }
        async fn execute_remote_step(
            &self,
            _req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            self.entered.notify_one();
            std::future::pending::<()>().await;
            unreachable!()
        }
    }
    let entered_hang = Arc::new(tokio::sync::Notify::new());
    let hang_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang_l.local_addr().unwrap().port();
    let eh = entered_hang.clone();
    let hang_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(HangWorker {
                    entered: eh,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(hang_l))
            .await;
    });
    let cancel_deleted = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let cd_srv = cancel_deleted.clone();
    let k8s_c_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
            post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
            get(|| async {
                Json(serde_json::json!({
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": "sb-hang", "podIPs": ["127.0.0.1"] }
                    }
                }))
            })
            .delete(
                move |axum::extract::Path(name): axum::extract::Path<String>| {
                    let cd = cd_srv.clone();
                    async move {
                        cd.lock().await.push(name);
                        StatusCode::OK
                    }
                },
            ),
        );
    let k8s_cl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_c_addr = k8s_cl.local_addr().unwrap();
    let k8s_c_srv = tokio::spawn(async move {
        let _ = axum::serve(k8s_cl, k8s_c_app).await;
    });
    let cancel_runner = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_c_addr}"),
                namespace: "ci".into(),
                warm_pool: "warm-pool".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: hang_port,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(3),
                worker_auth_token: None,
            },
            reg_rot,
        )
        .unwrap()
        .with_claim_queue_timeout(Duration::from_secs(5)),
    );
    let cr_run = cancel_runner.clone();
    let ws_dir = dir.path().to_path_buf();
    let abort_task = tokio::spawn(async move {
        let _ = cr_run
            .execute_step_with_context(
                &ws_dir,
                &crate::cluster::tests::mk_test_step("hang", vec!["true"]),
                &StepDispatchContext {
                    run_id: Some("run-abort".into()),
                    repo_id: "fike/sumex".into(),
                    risk_level: "HIGH".into(),
                    ..Default::default()
                },
            )
            .await;
    });
    tokio::time::timeout(Duration::from_secs(3), entered_hang.notified())
        .await
        .expect("HangWorker must receive execute_remote_step");
    abort_task.abort();
    let _ = abort_task.await;
    let dl = tokio::time::Instant::now() + Duration::from_secs(2);
    while cancel_deleted.lock().await.is_empty() {
        assert!(
            tokio::time::Instant::now() < dl,
            "ActiveClaimRpcGuard::drop must evict claim and issue DELETE on abort"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let lease_empty = {
        let map = cancel_runner.run_leases.lock().await;
        map.get("run-abort")
            .is_none_or(|l| l.state.lock().unwrap().active.is_empty())
    };
    assert!(lease_empty, "aborted claim must be evicted from run_leases");
    cancel_runner
        .drain_claim_cleanups(Duration::from_secs(2))
        .await;
    hang_srv.abort();
    k8s_c_srv.abort();
}

#[tokio::test]
async fn issue_459_bounded_and_queued_acquire_timeouts_use_remaining_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    tokio::time::pause();
    let reg2 = Arc::new(WorkerRegistry::new(cas, 30_000));

    // Bounded acquire waits full timeout duration (kills `+ -> -` deadline mutant).
    let t_b = tokio::time::Instant::now();
    assert!(
        reg2.acquire_worker_resources(
            "empty-b",
            "org/a",
            StepResourceDemand::default(),
            Duration::from_millis(80),
        )
        .await
        .is_err()
    );
    assert!(
        t_b.elapsed() >= Duration::from_millis(80),
        "expected bounded acquire to wait full 80ms, got {:?}",
        t_b.elapsed()
    );

    // Mid-wait wakeup during no_worker_timeout uses remaining time (kills `- -> +` mutant).
    let reg_q = reg2.clone();
    let waker = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        reg_q.slot_notify.notify_waiters();
    });
    let t_q = tokio::time::Instant::now();
    assert!(
        reg2.acquire_worker_resources_queued(
            "empty-q",
            "org/a",
            StepResourceDemand::default(),
            Duration::from_millis(120),
        )
        .await
        .is_err()
    );
    waker.await.unwrap();
    let q_elapsed = t_q.elapsed();
    assert!(
        q_elapsed >= Duration::from_millis(120) && q_elapsed < Duration::from_millis(200),
        "expected no_worker_timeout near 120ms after mid-wait notify, got {q_elapsed:?}"
    );
}
