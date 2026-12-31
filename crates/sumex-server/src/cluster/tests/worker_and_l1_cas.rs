// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn consistent_hash_ring_preserves_affinity_and_lists_all_workers() {
    let workers = vec![
        "worker-a".to_string(),
        "worker-b".to_string(),
        "worker-c".to_string(),
    ];
    let ring = ConsistentHashRing::rebuild(&workers);
    let order1 = ring.preference_order("fike/sumex");
    let order2 = ring.preference_order("fike/sumex");
    assert_eq!(order1, order2);
    assert_eq!(order1.len(), 3);

    let empty_ring = ConsistentHashRing::rebuild(&[]);
    assert!(empty_ring.preference_order("fike/sumex").is_empty());
}

#[test]
fn sanitize_symlink_target_allows_confined_relative_and_blocks_escapes() {
    assert_eq!(
        sanitize_symlink_target(Path::new(".claude/skills"), "../.agents/skills").unwrap(),
        PathBuf::from("../.agents/skills")
    );
    assert_eq!(
        sanitize_symlink_target(Path::new("src/alias.rs"), "./lib.rs").unwrap(),
        PathBuf::from("./lib.rs")
    );
    assert!(sanitize_symlink_target(Path::new("top"), "").is_err());
    assert!(sanitize_symlink_target(Path::new("top"), "a\0b").is_err());
    assert!(sanitize_symlink_target(Path::new(".claude/skills"), "/etc/passwd").is_err());
    assert!(sanitize_symlink_target(Path::new("top"), "../outside").is_err());
    assert!(
        sanitize_symlink_target(Path::new(".claude/skills"), "../.agents/../../outside").is_err()
    );
}

#[test]
fn write_back_outputs_enforces_symlink_integrity_sha256_and_mode() {
    let outer = tempfile::tempdir().unwrap();
    let outside_dir = outer.path().join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_victim = outside_dir.join("victim.txt");
    std::fs::write(&outside_victim, "intact").unwrap();

    let ws = outer.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    let payload = b"#!/bin/sh\necho hi\n";
    let valid_sha = hex::encode(Sha256::digest(payload));
    let mut step = mk_test_step("wb", vec!["true"]);
    step.outputs = vec!["**/*".into()];

    // 1. Valid output write-back preserves executable mode 0o755.
    write_back_outputs(
        &ws,
        &step,
        0,
        &[pb::WorkspaceFileEntry {
            path: "bin/run.sh".into(),
            sha256: valid_sha.clone(),
            mode: 0o100755,
            symlink_target: String::new(),
        }],
        &[pb::BlobChunk {
            sha256: valid_sha.clone(),
            data: payload.to_vec(),
        }],
    )
    .unwrap();
    assert_eq!(std::fs::read(ws.join("bin/run.sh")).unwrap(), payload);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(ws.join("bin/run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }

    // 2. Reject SHA-256 mismatch and invalid hex digest.
    let mismatch = write_back_outputs(
        &ws,
        &step,
        0,
        &[pb::WorkspaceFileEntry {
            path: "bin/bad.sh".into(),
            sha256: valid_sha,
            mode: 0o644,
            symlink_target: String::new(),
        }],
        &[pb::BlobChunk {
            sha256: hex::encode(Sha256::digest(payload)),
            data: b"tampered".to_vec(),
        }],
    );
    assert!(mismatch.is_err());
    assert!(!ws.join("bin/bad.sh").exists());

    let invalid_hex = write_back_outputs(
        &ws,
        &step,
        0,
        &[pb::WorkspaceFileEntry {
            path: "bin/badhex.sh".into(),
            sha256: "not-a-sha256".into(),
            mode: 0o644,
            symlink_target: String::new(),
        }],
        &[],
    );
    assert!(invalid_hex.is_err());

    // 3. Reject symlink ancestor and symlink leaf in `write_back_outputs`.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_dir, ws.join("out_link_dir")).unwrap();
        let pwn_bytes = b"pwn";
        let pwn_sha = hex::encode(Sha256::digest(pwn_bytes));
        let err_anc = write_back_outputs(
            &ws,
            &step,
            0,
            &[pb::WorkspaceFileEntry {
                path: "out_link_dir/pwn.txt".into(),
                sha256: pwn_sha.clone(),
                mode: 0o644,
                symlink_target: String::new(),
            }],
            &[pb::BlobChunk {
                sha256: pwn_sha.clone(),
                data: pwn_bytes.to_vec(),
            }],
        );
        assert!(err_anc.is_err());
        assert!(!outside_dir.join("pwn.txt").exists());

        std::os::unix::fs::symlink(&outside_victim, ws.join("leaf_link.txt")).unwrap();
        let err_leaf = write_back_outputs(
            &ws,
            &step,
            0,
            &[pb::WorkspaceFileEntry {
                path: "leaf_link.txt".into(),
                sha256: pwn_sha.clone(),
                mode: 0o644,
                symlink_target: String::new(),
            }],
            &[pb::BlobChunk {
                sha256: pwn_sha,
                data: pwn_bytes.to_vec(),
            }],
        );
        assert!(err_leaf.is_err());
        assert_eq!(std::fs::read_to_string(&outside_victim).unwrap(), "intact");
    }
}

#[tokio::test]
async fn fetch_blobs_requires_valid_workspace_token_valid_digest_and_listed_hash() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let outside = dir.path().join("host_secret.txt");
    std::fs::write(&outside, b"host-secret-bytes").unwrap();

    let unlisted_hash = cas.put_blob(b"unlisted-cas-blob").await.unwrap();
    let unlisted_hex = strip_sha256_prefix(&unlisted_hash).to_string();

    let listed_file = dir.path().join("allowed.txt");
    let listed_bytes = b"allowed-workspace-file";
    std::fs::write(&listed_file, listed_bytes).unwrap();
    let listed_hex = sumex_core::cas::sha256_hex(listed_bytes);

    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let mut by_hash = HashMap::new();
    by_hash.insert(listed_hex.clone(), listed_file);
    let _guard = registry.register_workspace("ws_valid".into(), by_hash);

    // 1. Empty or unknown workspace_token must fail with PermissionDenied
    for bad_tok in ["", "ws_unknown"] {
        let err = registry
            .fetch_blobs(bad_tok, std::slice::from_ref(&listed_hex))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    // 2. Traversal / malformed digests must fail with InvalidArgument
    for bad_digest in [
        "/etc/passwd",
        "../../host_secret.txt",
        "a",
        "aé",
        outside.to_str().unwrap(),
    ] {
        let err = registry
            .fetch_blobs("ws_valid", &[bad_digest.to_string()])
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    // 3. Unlisted CAS digest (even if present in CAS) must fail with NotFound
    let err = registry
        .fetch_blobs("ws_valid", &[unlisted_hex])
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::NotFound);

    // 4. Authorized listed digest succeeds (even if uppercase)
    let chunks = registry
        .fetch_blobs(
            "ws_valid",
            &[format!("sha256:{}", listed_hex.to_uppercase())],
        )
        .await
        .unwrap();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].sha256, listed_hex);
    assert_eq!(chunks[0].data, listed_bytes);
}

#[tokio::test]
async fn fifo_queue_runs_busy_tasks_beyond_no_worker_timeout_and_tracks_queued_steps() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    register_test_worker(&registry, "worker-1", "warm", 1, 1);

    let no_worker_timeout = Duration::from_millis(50);
    let demand = StepResourceDemand::default();

    // Hold the only worker slot for 80ms (> 50ms no_worker_timeout) while 3 tasks queue up.
    let holder = registry
        .acquire_worker_resources_queued_bounded(
            "warm",
            "org/fifo",
            demand,
            no_worker_timeout,
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();

    let observed = Arc::new(Mutex::new(Vec::<(usize, u64)>::new()));
    let mut handles = Vec::new();
    for task_id in 1..=3usize {
        let reg = registry.clone();
        let obs = observed.clone();
        handles.push(tokio::spawn(async move {
            let lease = reg
                .acquire_worker_resources_queued_bounded(
                    "warm",
                    "org/fifo",
                    demand,
                    no_worker_timeout,
                    Some(Duration::from_secs(5)),
                )
                .await?;
            let remaining_queued = reg.snapshot().queued_steps;
            obs.lock().unwrap().push((task_id, remaining_queued));
            tokio::time::sleep(Duration::from_millis(80)).await;
            drop(lease);
            Ok::<(), RunnerError>(())
        }));
        wait_for_queued_steps(&registry, task_id as u64).await;
    }

    // Wait longer than no_worker_timeout while the worker stays busy; queued tasks must remain alive.
    tokio::time::sleep(Duration::from_millis(70)).await;
    assert_eq!(registry.snapshot().queued_steps, 3);
    drop(holder);

    for h in handles {
        h.await.unwrap().unwrap();
    }

    let obs = observed.lock().unwrap().clone();
    assert_eq!(obs, vec![(1, 2), (2, 1), (3, 0)]);
    let snap = registry.snapshot();
    assert_eq!(snap.queued_steps, 0);
    assert_eq!(snap.in_flight_slots, 0);
}

#[tokio::test]
async fn queued_acquire_fails_when_pool_has_zero_healthy_workers() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    tokio::time::pause();
    let registry = Arc::new(WorkerRegistry::new(cas, 1_000));
    let demand = StepResourceDemand::default();

    // 1. Initially empty pool fails after no_worker_timeout.
    let start = tokio::time::Instant::now();
    let err = registry
        .acquire_worker_resources_queued("warm", "org/repo", demand, Duration::from_millis(50))
        .await
        .err()
        .expect("empty pool must fail after no_worker_timeout");
    assert!(
        err.to_string()
            .contains("no ready worker available in pool 'warm' within 50ms"),
        "unexpected error: {err}"
    );
    assert!(start.elapsed() >= Duration::from_millis(50));
    assert_eq!(registry.snapshot().queued_steps, 0);

    // 2. Worker deregistering while waiter is queued triggers immediate countdown & failure.
    register_test_worker(&registry, "worker-1", "warm", 1, 1);
    let holder = registry
        .acquire_worker_resources_queued("warm", "org/repo", demand, Duration::from_millis(50))
        .await
        .unwrap();
    let reg_dereg = registry.clone();
    let waiter = tokio::spawn(async move {
        reg_dereg
            .acquire_worker_resources_queued("warm", "org/repo", demand, Duration::from_millis(50))
            .await
    });
    wait_for_queued_steps(&registry, 1).await;

    // Stay healthy & busy past 50ms -> waiter stays queued.
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert_eq!(registry.snapshot().queued_steps, 1);

    let dereg_at = tokio::time::Instant::now();
    assert!(registry.deregister_worker("worker-1"));
    drop(holder);
    let err = tokio::time::timeout(Duration::from_millis(150), waiter)
        .await
        .expect("deregister_worker must notify queued waiter promptly")
        .unwrap()
        .err()
        .expect("waiter must fail when 0 workers remain");
    assert!(
        err.to_string()
            .contains("no ready worker available in pool 'warm' within 50ms"),
        "unexpected error: {err}"
    );
    assert!(dereg_at.elapsed() >= Duration::from_millis(50));
    assert_eq!(registry.snapshot().queued_steps, 0);

    // 3. Transient 0-worker period clears no_worker_since when an active worker appears.
    let reset_head = tokio::spawn({
        let reg = registry.clone();
        async move {
            let lease = reg
                .acquire_worker_resources_queued(
                    "warm",
                    "org/repo",
                    demand,
                    Duration::from_millis(80),
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(90)).await;
            drop(lease);
        }
    });
    wait_for_queued_steps(&registry, 1).await;

    let reset_second = tokio::spawn({
        let reg = registry.clone();
        async move {
            reg.acquire_worker_resources_queued(
                "warm",
                "org/repo",
                demand,
                Duration::from_millis(80),
            )
            .await
        }
    });
    wait_for_queued_steps(&registry, 2).await;

    // Wait 45ms (< 80ms) with 0 workers, then register worker-temp so reset_head occupies it
    // while reset_second remains queued past the original 80ms mark.
    tokio::time::sleep(Duration::from_millis(45)).await;
    register_test_worker(&registry, "worker-temp", "warm", 1, 1);
    wait_for_queued_steps(&registry, 1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(registry.snapshot().queued_steps, 1);

    // Deregister worker-temp while reset_head still holds it so reset_second cannot reserve it,
    // forcing a fresh 80ms countdown (still queued at 35ms, fails only after ~80ms).
    assert!(registry.deregister_worker("worker-temp"));
    tokio::time::sleep(Duration::from_millis(35)).await;
    assert_eq!(registry.snapshot().queued_steps, 1);
    let reset_err = tokio::time::timeout(Duration::from_millis(150), reset_second)
        .await
        .expect("second waiter must fail after fresh 80ms countdown")
        .unwrap()
        .err()
        .expect("deregistered pool must fail");
    assert!(
        reset_err
            .to_string()
            .contains("no ready worker available in pool 'warm' within 80ms"),
        "unexpected error: {reset_err}"
    );
    reset_head.await.unwrap();

    // 4. Worker expiring silently via heartbeat TTL uses wall-clock unix_now_ms(); resume real time.
    tokio::time::resume();
    register_test_worker(&registry, "worker-ttl", "warm", 1, 1);
    let ttl_holder = registry
        .acquire_worker_resources_queued("warm", "org/repo", demand, Duration::from_millis(50))
        .await
        .unwrap();
    let reg_ttl = registry.clone();
    let ttl_waiter = tokio::spawn(async move {
        reg_ttl
            .acquire_worker_resources_queued("warm", "org/repo", demand, Duration::from_millis(50))
            .await
    });
    wait_for_queued_steps(&registry, 1).await;
    // Wait for heartbeat_ttl_ms (1_000ms) + poll/timeout. Keep ttl_holder alive so slot isn't freed.
    let ttl_err = tokio::time::timeout(Duration::from_millis(4_000), ttl_waiter)
        .await
        .expect("expired worker must cause waiter to fail")
        .unwrap()
        .err()
        .expect("expired worker pool must fail");
    assert!(
        ttl_err
            .to_string()
            .contains("no ready worker available in pool 'warm' within 50ms"),
        "unexpected error: {ttl_err}"
    );
    drop(ttl_holder);
    assert_eq!(registry.snapshot().queued_steps, 0);
}

#[tokio::test]
async fn queued_acquire_wakes_immediately_on_worker_scale_up() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    tokio::time::pause();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let reg_w = registry.clone();
    let waiter = tokio::spawn(async move {
        reg_w
            .acquire_worker_resources_queued(
                "warm",
                "org/repo",
                StepResourceDemand::default(),
                Duration::from_secs(5),
            )
            .await
    });
    wait_for_queued_steps(&registry, 1).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    register_test_worker(&registry, "worker-scaled", "warm", 1, 1);
    let lease = tokio::time::timeout(Duration::from_millis(100), waiter)
        .await
        .expect("register_worker must wake queued waiter immediately")
        .unwrap()
        .unwrap();
    assert_eq!(lease.worker_id, "worker-scaled");
    assert_eq!(registry.snapshot().queued_steps, 0);
}

#[tokio::test]
async fn queued_acquire_bounded_fails_when_workers_stay_busy_past_queue_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    tokio::time::pause();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    register_test_worker(&registry, "worker-busy", "warm", 1, 1);

    let demand = StepResourceDemand::default();
    let holder = registry
        .acquire_worker_resources_queued_bounded(
            "warm",
            "org/repo",
            demand,
            Duration::from_secs(5),
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();

    let reg1 = registry.clone();
    let first_waiter = tokio::spawn(async move {
        reg1.acquire_worker_resources_queued_bounded(
            "warm",
            "org/repo",
            demand,
            Duration::from_secs(5),
            Some(Duration::from_millis(60)),
        )
        .await
    });
    wait_for_queued_steps(&registry, 1).await;

    let reg2 = registry.clone();
    let second_waiter = tokio::spawn(async move {
        reg2.acquire_worker_resources_queued_bounded(
            "warm",
            "org/repo",
            demand,
            Duration::from_secs(5),
            Some(Duration::from_secs(5)),
        )
        .await
    });
    wait_for_queued_steps(&registry, 2).await;

    let err = tokio::time::timeout(Duration::from_millis(250), first_waiter)
        .await
        .expect("bounded queue waiter must time out despite active busy worker")
        .unwrap()
        .err()
        .expect("expected queue timeout error");
    let msg = err.to_string();
    assert!(
        msg.contains("step queued in pool 'warm' timed out after 60ms")
            && msg.contains("1 active workers"),
        "unexpected bounded queue timeout message: {msg}"
    );

    drop(holder);
    let second_lease = tokio::time::timeout(Duration::from_millis(200), second_waiter)
        .await
        .expect("second waiter must be promoted after holder drops")
        .unwrap()
        .unwrap();
    drop(second_lease);
    assert_eq!(registry.snapshot().queued_steps, 0);
}

#[tokio::test]
async fn queued_acquire_bounded_succeeds_past_no_worker_timeout_within_queue_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    tokio::time::pause();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    register_test_worker(&registry, "worker-busy", "warm", 1, 1);

    let demand = StepResourceDemand::default();
    let holder = registry
        .acquire_worker_resources_queued_bounded(
            "warm",
            "org/repo",
            demand,
            Duration::from_millis(40),
            Some(Duration::from_millis(500)),
        )
        .await
        .unwrap();

    let reg = registry.clone();
    let waiter = tokio::spawn(async move {
        reg.acquire_worker_resources_queued_bounded(
            "warm",
            "org/repo",
            demand,
            Duration::from_millis(40),
            Some(Duration::from_millis(500)),
        )
        .await
    });
    wait_for_queued_steps(&registry, 1).await;

    // Hold busy beyond no_worker_timeout (40ms) but well below queue_timeout (500ms).
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(registry.snapshot().queued_steps, 1);
    drop(holder);

    let lease = tokio::time::timeout(Duration::from_millis(200), waiter)
        .await
        .expect("waiter must stay queued while worker is active within queue_timeout")
        .unwrap()
        .unwrap();
    drop(lease);
    assert_eq!(registry.snapshot().queued_steps, 0);
}

#[tokio::test]
async fn queued_acquire_bounded_enforces_no_worker_timeout_before_long_queue_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    tokio::time::pause();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let start = tokio::time::Instant::now();
    let err = registry
        .acquire_worker_resources_queued_bounded(
            "warm",
            "org/repo",
            StepResourceDemand::default(),
            Duration::from_millis(50),
            Some(Duration::from_secs(5)),
        )
        .await
        .err()
        .expect("0-worker pool must fail at no_worker_timeout before long queue_timeout");
    let msg = err.to_string();
    assert!(
        msg.contains("no ready worker available in pool 'warm' within 50ms")
            && msg.contains("0 healthy workers registered"),
        "unexpected 0-worker timeout error: {msg}"
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(registry.snapshot().queued_steps, 0);
}

#[tokio::test]
async fn fetch_blobs_with_budget_splits_batches_and_guards_oversized_single_blob() {
    use prost::Message as _;
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let mut by_hash = HashMap::new();
    let mut digests = Vec::new();
    for i in 0..3u8 {
        let data = vec![b'x' + i; 128];
        let hex = sumex_core::cas::sha256_hex(&data);
        let p = dir.path().join(format!("f{i}.bin"));
        std::fs::write(&p, &data).unwrap();
        by_hash.insert(hex.clone(), p);
        digests.push(hex);
    }
    let _guard = registry.register_workspace("ws_budget".into(), by_hash);

    // Requesting duplicates deduplicates and respects byte budget.
    let mut with_dup = digests.clone();
    with_dup.push(digests[0].clone());
    let first_batch = registry
        .fetch_blobs_with_budget("ws_budget", &with_dup, 420)
        .await
        .unwrap();
    assert_eq!(first_batch.len(), 2);
    assert_eq!(
        pb::FetchBlobsResponse {
            blobs: first_batch.clone()
        }
        .encoded_len(),
        first_batch.iter().map(blob_chunk_wire_len).sum::<usize>()
    );
    assert!(
        pb::FetchBlobsResponse { blobs: first_batch }.encoded_len() <= 420,
        "first batch exceeded budget"
    );

    // Even if budget is smaller than one blob (below MAX_SINGLE_FETCH_BLOB_BYTES),
    // at least 1 blob is returned so workers make forward progress.
    let single_over_budget = registry
        .fetch_blobs_with_budget("ws_budget", &digests[2..], 10)
        .await
        .unwrap();
    assert_eq!(single_over_budget.len(), 1);
    assert_eq!(single_over_budget[0].sha256, digests[2]);

    // Empty-response server guard prevents infinite fetch loop on worker.
    struct EmptyFetchRegistry;
    #[tonic::async_trait]
    impl pb::worker_registry_service_server::WorkerRegistryService for EmptyFetchRegistry {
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
            Ok(Response::new(pb::FetchBlobsResponse { blobs: vec![] }))
        }
    }
    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", cp_listener.local_addr().unwrap());
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(cp_listener);
        let _ = Server::builder()
            .add_service(
                pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
                    EmptyFetchRegistry,
                ),
            )
            .serve_with_incoming(incoming)
            .await;
    });
    let w_dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc =
        WorkerNodeServiceImpl::new("empty-fetch-w".into(), Arc::new(LocalIsolatedRunner), l1, 1);
    let req = pb::ExecuteRemoteStepRequest {
        run_id: "r".into(),
        workspace_token: "t".into(),
        control_plane_endpoint: cp_url,
        files: vec![pb::WorkspaceFileEntry {
            path: "missing.bin".into(),
            sha256: digests[0].clone(),
            mode: 0o644,
            symlink_target: String::new(),
        }],
        step_spec_json: serde_json::to_string(&mk_test_step("s", vec!["true"])).unwrap(),
        ..Default::default()
    };
    let err = pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
        &w_svc,
        Request::new(req),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Internal);
}

#[tokio::test]
async fn worker_registry_reconciles_inflight_across_ttl_deregister_and_snapshot_saturates() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 1_000));

    // 1. TTL expiry while lease1 is held + same-endpoint re-registration must NOT reset in_flight to 0.
    let req_w1 = pb::RegisterWorkerRequest {
        worker_id: "w-ttl".into(),
        endpoint: "http://127.0.0.1:53001".into(),
        pool: "ttl-pool".into(),
        backend: "local_isolated".into(),
        max_slots: 1,
        capacity_vcpus: 4,
        capacity_memory_mb: 4096,
        boot_nonce: "boot-w1".into(),
    };
    registry.register_worker(&req_w1);
    let lease1 = registry
        .acquire_worker_resources(
            "ttl-pool",
            "org/repo",
            StepResourceDemand {
                vcpus: 4,
                memory_mb: 4096,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(1_050)).await;
    assert_eq!(registry.active_worker_count("ttl-pool"), 0);

    registry.register_worker(&req_w1);
    let snap = registry.snapshot();
    assert_eq!(snap.workers.len(), 1);
    assert_eq!(snap.workers[0].in_flight, 1);
    assert_eq!(snap.workers[0].used_vcpus, 4);
    assert_eq!(snap.workers[0].used_memory_mb, 4096);
    assert!(
        registry
            .acquire_worker_resources(
                "ttl-pool",
                "org/repo",
                StepResourceDemand::default(),
                Duration::from_millis(30),
            )
            .await
            .is_err(),
        "re-registered worker must not oversubscribe while lease1 is still held"
    );
    drop(lease1);
    let snap_after = registry.snapshot();
    assert_eq!(snap_after.workers[0].in_flight, 0);
    assert_eq!(snap_after.workers[0].used_vcpus, 0);
    assert_eq!(snap_after.workers[0].used_memory_mb, 0);

    // 1b. Explicit deregister + re-register on SAME endpoint preserves in-flight reservations.
    let lease_same = registry
        .acquire_worker_resources(
            "ttl-pool",
            "org/repo",
            StepResourceDemand {
                vcpus: 2,
                memory_mb: 1024,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert!(registry.deregister_worker("w-ttl"));
    registry.register_worker(&req_w1);
    let snap_same = registry.snapshot();
    let w_same = snap_same
        .workers
        .iter()
        .find(|w| w.worker_id == "w-ttl")
        .unwrap();
    assert_eq!(w_same.in_flight, 1);
    assert_eq!(w_same.used_vcpus, 2);
    assert_eq!(w_same.used_memory_mb, 1024);
    drop(lease_same);
    let snap_same_after = registry.snapshot();
    let w_same_after = snap_same_after
        .workers
        .iter()
        .find(|w| w.worker_id == "w-ttl")
        .unwrap();
    assert_eq!(w_same_after.in_flight, 0);
    assert_eq!(w_same_after.used_vcpus, 0);
    assert_eq!(w_same_after.used_memory_mb, 0);

    // 2. Deregister + re-register on NEW endpoint isolates old lease so dropping old lease never corrupts new one.
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-gen".into(),
        endpoint: "http://127.0.0.1:53011".into(),
        pool: "gen-pool".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 4,
        capacity_memory_mb: 4096,
        boot_nonce: String::new(),
    });
    let old_lease = registry
        .acquire_worker_resources(
            "gen-pool",
            "org/repo",
            StepResourceDemand {
                vcpus: 2,
                memory_mb: 2048,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert!(registry.deregister_worker("w-gen"));
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-gen".into(),
        endpoint: "http://127.0.0.1:53012".into(),
        pool: "gen-pool".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 4,
        capacity_memory_mb: 4096,
        boot_nonce: String::new(),
    });
    let new_lease = registry
        .acquire_worker_resources(
            "gen-pool",
            "org/repo",
            StepResourceDemand {
                vcpus: 2,
                memory_mb: 2048,
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    drop(old_lease);
    let snap_gen = registry.snapshot();
    let w_gen = snap_gen
        .workers
        .iter()
        .find(|w| w.worker_id == "w-gen")
        .unwrap();
    assert_eq!(w_gen.in_flight, 1);
    assert_eq!(w_gen.used_vcpus, 2);
    assert_eq!(w_gen.used_memory_mb, 2048);
    drop(new_lease);

    // 3. snapshot() saturates instead of overflowing when capacities sum beyond u32::MAX.
    for wid in ["w-max-1", "w-max-2"] {
        registry.register_worker(&pb::RegisterWorkerRequest {
            worker_id: wid.into(),
            endpoint: format!("http://127.0.0.1:5400{wid}"),
            pool: "max-pool".into(),
            backend: "local_isolated".into(),
            max_slots: u32::MAX / 2 + 100,
            capacity_vcpus: u32::MAX,
            capacity_memory_mb: u32::MAX,
            boot_nonce: String::new(),
        });
    }
    let max_snap = registry.snapshot();
    assert_eq!(max_snap.total_slots, u32::MAX);
    assert_eq!(max_snap.total_vcpus, u32::MAX);
    assert_eq!(max_snap.total_memory_mb, u32::MAX);
}

#[test]
fn l1_cas_normalizes_uppercase_digests_consistently() {
    let dir = tempfile::tempdir().unwrap();
    let l1 = L1CasStore::open(dir.path()).unwrap();

    let data_a = b"l1-cas-upper-put";
    let lower_a = sumex_core::cas::sha256_hex(data_a);
    let upper_a = lower_a.to_uppercase();
    let prefixed_upper_a = format!("sha256:{upper_a}");

    // Storing with sha256:UPPERCASE must be found by lowercase and uppercase lookups.
    l1.put_verified(&prefixed_upper_a, data_a).unwrap();
    assert!(l1.has(&lower_a).unwrap());
    assert!(l1.has(&upper_a).unwrap());
    assert!(l1.has(&prefixed_upper_a).unwrap());
    assert_eq!(l1.get(&lower_a).unwrap(), data_a);
    assert_eq!(l1.get(&upper_a).unwrap(), data_a);
    assert_eq!(l1.get(&prefixed_upper_a).unwrap(), data_a);
    assert_eq!(
        l1.object_path(&upper_a).unwrap(),
        l1.object_path(&lower_a).unwrap()
    );

    let data_b = b"l1-cas-lower-put";
    let lower_b = sumex_core::cas::sha256_hex(data_b);
    let upper_b = lower_b.to_uppercase();
    l1.put_verified(&lower_b, data_b).unwrap();
    assert!(l1.has(&upper_b).unwrap());
    assert!(l1.has(&format!("sha256:{upper_b}")).unwrap());
    assert_eq!(l1.get(&upper_b).unwrap(), data_b);

    // Malformed digests must be rejected.
    for bad in ["", "not-hex", "../escape", &"g".repeat(64)] {
        assert!(l1.has(bad).is_err());
        assert!(l1.get(bad).is_err());
        assert!(l1.object_path(bad).is_err());
        assert!(l1.put_verified(bad, data_a).is_err());
    }
}

#[test]
fn issue_66_red_worker_manifest_filters_by_step_inputs_retains_manifests_workdir_and_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Create workspace with scoped inputs, unrelated large blobs, required build manifests, workdir files, and symlinks
    std::fs::create_dir_all(root.join("crates/api/src")).unwrap();
    std::fs::create_dir_all(root.join("crates/other/src")).unwrap();
    std::fs::create_dir_all(root.join("crates/other/assets")).unwrap();
    std::fs::create_dir_all(root.join(".cargo")).unwrap();
    std::fs::create_dir_all(root.join(".sumex")).unwrap();
    std::fs::create_dir_all(root.join(".agents/skills/ci")).unwrap();
    std::fs::create_dir_all(root.join(".claude")).unwrap();
    std::fs::create_dir_all(root.join("docs")).unwrap();

    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/api\", \"crates/other\"]\n",
    )
    .unwrap();
    std::fs::write(root.join("Cargo.lock"), "# lock\n").unwrap();
    std::fs::write(root.join(".cargo/config.toml"), "[net]\noffline = true\n").unwrap();
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.98\"\n",
    )
    .unwrap();
    std::fs::write(root.join(".sumex/pipeline.ts"), "export default {};\n").unwrap();
    std::fs::write(root.join("package.json"), "{}\n").unwrap();
    std::fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").unwrap();
    std::fs::write(root.join("go.mod"), "module example.com/app\n").unwrap();
    std::fs::write(root.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();
    std::fs::write(
        root.join("crates/api/Cargo.toml"),
        "[package]\nname = \"api\"\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/api/tsconfig.build.json"), "{}\n").unwrap();
    std::fs::write(root.join("crates/api/src/lib.rs"), "pub fn api() {}\n").unwrap();
    std::fs::write(
        root.join("crates/other/Cargo.toml"),
        "[package]\nname = \"other\"\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/other/src/lib.rs"), "pub fn other() {}\n").unwrap();
    std::fs::write(
        root.join("crates/other/src/internal.rs"),
        "pub fn internal() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("clippy.toml"),
        "too-many-arguments-threshold = 8\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/other/assets/huge.bin"), vec![b'X'; 4096]).unwrap();
    std::fs::write(root.join("docs/manual.txt"), "unrelated doc\n").unwrap();
    std::fs::write(root.join("README.md"), "linked readme\n").unwrap();
    std::fs::write(root.join(".agents/skills/ci/SKILL.md"), "skill\n").unwrap();
    std::fs::write(
        root.join(".agents/unrelated.txt"),
        "unreferenced agent file\n",
    )
    .unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../.agents/skills", root.join(".claude/skills")).unwrap();
        std::os::unix::fs::symlink("../../README.md", root.join("crates/api/GUIDE.md")).unwrap();
    }

    let index = WorkspaceFileIndex::scan(root).unwrap();
    let ctx = StepDispatchContext {
        repo_id: "org/repo".into(),
        risk_level: "LOW".into(),
        file_hashes: index.files_arc(),
        symlinks: index.symlinks_arc(),
        ..StepDispatchContext::default()
    };

    // 1. Empty `step.inputs` -> full manifest
    let full_step = mk_test_step("full", vec!["true"]);
    let (full_entries, full_by_hash) = build_workspace_manifest(root, &full_step, &ctx).unwrap();
    assert!(
        full_entries
            .iter()
            .any(|e| e.path == "crates/other/assets/huge.bin")
    );
    assert!(full_entries.iter().any(|e| e.path == "docs/manual.txt"));
    assert_eq!(
        full_entries.len(),
        index.files().len() + index.symlinks().len()
    );
    assert!(!full_by_hash.is_empty());

    // 2. Scoped `step.inputs` with `workdir = "crates/api"` and symlink inputs
    let mut scoped_step = mk_test_step("api-test", vec!["cargo", "test"]);
    scoped_step.workdir = "crates/api".into();
    scoped_step.inputs = vec![
        "src/**/*.rs".into(),
        "crates/api/GUIDE.md".into(),
        ".claude/**".into(),
    ];

    let (scoped_entries, scoped_by_hash) =
        build_workspace_manifest(root, &scoped_step, &ctx).unwrap();
    let paths: HashSet<&str> = scoped_entries.iter().map(|e| e.path.as_str()).collect();

    // Retained: workdir-relative match, repo-relative matches, required manifests, symlink targets
    assert!(paths.contains("crates/api/src/lib.rs"));
    assert!(paths.contains("Cargo.toml"));
    assert!(paths.contains("Cargo.lock"));
    assert!(paths.contains(".cargo/config.toml"));
    assert!(paths.contains("rust-toolchain.toml"));
    assert!(paths.contains(".sumex/pipeline.ts"));
    assert!(paths.contains("package.json"));
    assert!(paths.contains("pnpm-lock.yaml"));
    assert!(paths.contains("go.mod"));
    assert!(paths.contains("pyproject.toml"));
    assert!(paths.contains("crates/api/Cargo.toml"));
    assert!(paths.contains("crates/api/tsconfig.build.json"));
    assert!(paths.contains("crates/other/Cargo.toml"));
    assert!(paths.contains("crates/other/src/lib.rs"));
    assert!(paths.contains("clippy.toml"));
    #[cfg(unix)]
    {
        assert!(paths.contains(".claude/skills"));
        assert!(paths.contains(".agents/skills/ci/SKILL.md"));
        assert!(paths.contains("crates/api/GUIDE.md"));
        assert!(paths.contains("README.md"));
    }

    // Filtered out: unrelated large blobs, other crate non-entrypoint sources, docs, unreferenced `.agents`
    assert!(
        !paths.contains("crates/other/assets/huge.bin"),
        "unrelated huge.bin must be filtered out: {paths:?}"
    );
    assert!(!paths.contains("crates/other/src/internal.rs"));
    assert!(!paths.contains("docs/manual.txt"));
    assert!(!paths.contains(".agents/unrelated.txt"));

    // `by_hash` must NOT contain hash of filtered-out unique huge.bin
    let huge_hex = index.files().get("crates/other/assets/huge.bin").unwrap();
    assert!(!scoped_by_hash.contains_key(huge_hex));

    // 3. Invalid glob in `step.inputs` safely falls back to full manifest
    let mut bad_glob_step = mk_test_step("bad-glob", vec!["true"]);
    bad_glob_step.inputs = vec!["[unclosed".into()];
    let (fallback_entries, _) = build_workspace_manifest(root, &bad_glob_step, &ctx).unwrap();
    assert_eq!(fallback_entries.len(), full_entries.len());

    // 4. Escaping symlink included by `step.inputs` is still rejected, while unreferenced escaping symlink is skipped
    #[cfg(unix)]
    {
        let mut bad_sym_ctx = ctx.clone();
        Arc::make_mut(&mut bad_sym_ctx.symlinks)
            .insert("crates/api/escape".into(), "../../../etc/passwd".into());
        let mut esc_step = mk_test_step("esc", vec!["true"]);
        esc_step.inputs = vec!["crates/api/**".into()];
        assert!(build_workspace_manifest(root, &esc_step, &bad_sym_ctx).is_err());

        let mut skip_ctx = ctx.clone();
        Arc::make_mut(&mut skip_ctx.symlinks)
            .insert("docs/unrelated_escape".into(), "../../../etc/passwd".into());
        let (skipped_entries, _) = build_workspace_manifest(root, &scoped_step, &skip_ctx).unwrap();
        assert!(
            !skipped_entries
                .iter()
                .any(|e| e.path == "docs/unrelated_escape")
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn issue_66_red_worker_hardlinks_readonly_or_overlay_blobs_and_copies_writable_or_mismatched()
{
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let cas_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(cas_dir.path()).unwrap());

    let ro_bytes = b"readonly-script";
    let ro_hex = sumex_core::cas::sha256_hex(ro_bytes);
    l1.put_verified(&ro_hex, ro_bytes).unwrap();
    let ro_cas_path = l1.object_path(&ro_hex).unwrap();
    std::fs::set_permissions(&ro_cas_path, std::fs::Permissions::from_mode(0o444)).unwrap();

    let rx_bytes = b"#!/bin/sh\necho ro\n";
    let rx_hex = sumex_core::cas::sha256_hex(rx_bytes);
    l1.put_verified(&rx_hex, rx_bytes).unwrap();
    let rx_cas_path = l1.object_path(&rx_hex).unwrap();
    std::fs::set_permissions(&rx_cas_path, std::fs::Permissions::from_mode(0o555)).unwrap();

    let rw_bytes = b"writable-source";
    let rw_hex = sumex_core::cas::sha256_hex(rw_bytes);
    l1.put_verified(&rw_hex, rw_bytes).unwrap();
    let rw_cas_path = l1.object_path(&rw_hex).unwrap();
    std::fs::set_permissions(&rw_cas_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let exec_bytes = b"#!/bin/sh\necho exec\n";
    let exec_hex = sumex_core::cas::sha256_hex(exec_bytes);
    l1.put_verified(&exec_hex, exec_bytes).unwrap();
    let exec_cas_path = l1.object_path(&exec_hex).unwrap();
    std::fs::set_permissions(&exec_cas_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Local runner (read_only_lowerdir == false) MUST copy even read-only modes (0o444 / 0o555)
    // so a same-UID step cannot `chmod u+w` and poison the shared L1 CAS inode.
    let ro_dst = ws_dir.path().join("ro.txt");
    assert_eq!(
        materialize_blob_file(&ro_cas_path, &ro_dst, 0o444, false).unwrap(),
        MaterializeStrategy::Copy
    );
    let ro_src_meta = std::fs::metadata(&ro_cas_path).unwrap();
    let ro_dst_meta = std::fs::metadata(&ro_dst).unwrap();
    assert_ne!(ro_dst_meta.ino(), ro_src_meta.ino());
    assert_eq!(ro_src_meta.permissions().mode() & 0o777, 0o444);
    assert_eq!(ro_dst_meta.permissions().mode() & 0o777, 0o444);
    let ro_orig_bytes = std::fs::read(&ro_cas_path).unwrap();
    std::fs::set_permissions(&ro_dst, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&ro_dst, b"poisoned-by-local-step").unwrap();
    assert_eq!(std::fs::read(&ro_cas_path).unwrap(), ro_orig_bytes);
    assert_eq!(
        std::fs::metadata(&ro_cas_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );

    let rx_dst = ws_dir.path().join("rx.sh");
    assert_eq!(
        materialize_blob_file(&rx_cas_path, &rx_dst, 0o555, false).unwrap(),
        MaterializeStrategy::Copy
    );
    assert_ne!(
        std::fs::metadata(&rx_dst).unwrap().ino(),
        std::fs::metadata(&rx_cas_path).unwrap().ino()
    );

    // 2. Writable blob (0o644) under local_isolated (read_only_lowerdir == false) MUST copy
    let rw_local_dst = ws_dir.path().join("rw_local.rs");
    assert_eq!(
        materialize_blob_file(&rw_cas_path, &rw_local_dst, 0o644, false).unwrap(),
        MaterializeStrategy::Copy
    );
    let rw_src_meta = std::fs::metadata(&rw_cas_path).unwrap();
    let rw_local_meta = std::fs::metadata(&rw_local_dst).unwrap();
    assert_ne!(rw_local_meta.ino(), rw_src_meta.ino());
    std::fs::write(&rw_local_dst, b"mutated-in-step").unwrap();
    std::fs::set_permissions(&rw_local_dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(std::fs::read(&rw_cas_path).unwrap(), rw_bytes);
    assert_eq!(
        std::fs::metadata(&rw_cas_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );

    // 3. Writable blob (0o644 & 0o755) with matching mode under overlay_isolated (read_only_lowerdir == true) MUST hardlink
    let rw_ovl_dst = ws_dir.path().join("rw_ovl.rs");
    assert_eq!(
        materialize_blob_file(&rw_cas_path, &rw_ovl_dst, 0o644, true).unwrap(),
        MaterializeStrategy::HardLink
    );
    assert_eq!(
        std::fs::metadata(&rw_ovl_dst).unwrap().ino(),
        std::fs::metadata(&rw_cas_path).unwrap().ino()
    );
    assert!(std::fs::metadata(&rw_cas_path).unwrap().nlink() >= 2);

    let exec_ovl_dst = ws_dir.path().join("exec_ovl.sh");
    assert_eq!(
        materialize_blob_file(&exec_cas_path, &exec_ovl_dst, 0o755, true).unwrap(),
        MaterializeStrategy::HardLink
    );
    assert_eq!(
        std::fs::metadata(&exec_ovl_dst).unwrap().ino(),
        std::fs::metadata(&exec_cas_path).unwrap().ino()
    );

    // 4. Mismatched mode (0o755 requested vs 0o644 CAS blob, even in overlay_isolated) MUST copy & chmod dst only
    let mismatch_dst = ws_dir.path().join("mismatch.sh");
    assert_eq!(
        materialize_blob_file(&rw_cas_path, &mismatch_dst, 0o4755, true).unwrap(),
        MaterializeStrategy::Copy
    );
    let mismatch_meta = std::fs::metadata(&mismatch_dst).unwrap();
    assert_ne!(
        mismatch_meta.ino(),
        std::fs::metadata(&rw_cas_path).unwrap().ino()
    );
    assert_eq!(mismatch_meta.permissions().mode() & 0o7777, 0o755);
    assert_eq!(
        std::fs::metadata(&rw_cas_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );

    // 5. End-to-end wiring check through WorkerNodeServiceImpl::materialize_workspace
    let local_svc = WorkerNodeServiceImpl::new(
        "w-local".into(),
        Arc::new(LocalIsolatedRunner),
        l1.clone(),
        2,
    );
    let ovl_svc = WorkerNodeServiceImpl::new(
        "w-ovl".into(),
        Arc::new(sumex_runner::OverlayIsolatedRunner),
        l1,
        2,
    );
    let req = pb::ExecuteRemoteStepRequest {
        run_id: "r".into(),
        workspace_token: "t".into(),
        control_plane_endpoint: String::new(),
        files: vec![
            pb::WorkspaceFileEntry {
                path: "ro.txt".into(),
                sha256: ro_hex.clone(),
                mode: 0o444,
                symlink_target: String::new(),
            },
            pb::WorkspaceFileEntry {
                path: "rw.rs".into(),
                sha256: rw_hex.clone(),
                mode: 0o644,
                symlink_target: String::new(),
            },
            pb::WorkspaceFileEntry {
                path: "promoted.sh".into(),
                sha256: rw_hex,
                mode: 0o755,
                symlink_target: String::new(),
            },
        ],
        step_spec_json: "{}".into(),
        ..Default::default()
    };

    let (local_ws, _, _) = local_svc.materialize_workspace(&req).await.unwrap();
    assert_ne!(
        std::fs::metadata(local_ws.path().join("ro.txt"))
            .unwrap()
            .ino(),
        std::fs::metadata(&ro_cas_path).unwrap().ino()
    );
    assert_ne!(
        std::fs::metadata(local_ws.path().join("rw.rs"))
            .unwrap()
            .ino(),
        std::fs::metadata(&rw_cas_path).unwrap().ino()
    );

    let (ovl_ws, _, _) = ovl_svc.materialize_workspace(&req).await.unwrap();
    assert_eq!(
        std::fs::metadata(ovl_ws.path().join("rw.rs"))
            .unwrap()
            .ino(),
        std::fs::metadata(&rw_cas_path).unwrap().ino()
    );
    assert_ne!(
        std::fs::metadata(ovl_ws.path().join("promoted.sh"))
            .unwrap()
            .ino(),
        std::fs::metadata(&rw_cas_path).unwrap().ino()
    );
    assert_eq!(
        std::fs::metadata(ovl_ws.path().join("promoted.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
}

#[cfg(unix)]
#[tokio::test]
async fn perf_c1_l1_cas_mode_variants_reflink_touch_and_lru_quota() {
    use super::l1_cas::{cacheable_variant_mode, copy_or_reflink_file_with, touch_path_mtime};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // 1. Variant mode classification matrix.
    assert_eq!(cacheable_variant_mode(0o444, false), None);
    assert_eq!(cacheable_variant_mode(0o555, false), None);
    assert_eq!(cacheable_variant_mode(0o555, true), Some(0o555));
    assert_eq!(cacheable_variant_mode(0o644, false), None);
    assert_eq!(cacheable_variant_mode(0o644, true), Some(0o644));
    assert_eq!(cacheable_variant_mode(0o755, false), None);
    assert_eq!(cacheable_variant_mode(0o755, true), Some(0o755));
    assert_eq!(cacheable_variant_mode(0o600, true), None);

    // 2. copy_or_reflink_file_with honors reflink hit and falls back to byte copy.
    let tmp = tempfile::tempdir().unwrap();
    let src_f = tmp.path().join("src.bin");
    let dst_hit = tmp.path().join("hit.bin");
    let dst_copy = tmp.path().join("copy.bin");
    std::fs::write(&src_f, b"reflink-bytes").unwrap();
    assert!(copy_or_reflink_file_with(&src_f, &dst_hit, |_, _| true).unwrap());
    assert!(!copy_or_reflink_file_with(&src_f, &dst_copy, |_, _| false).unwrap());
    assert_eq!(std::fs::read(&dst_copy).unwrap(), b"reflink-bytes");

    // 3. touch_path_mtime advances stale 0o444 file mtime and skips fresh files.
    let ro_f = tmp.path().join("ro.bin");
    std::fs::write(&ro_f, b"ro").unwrap();
    std::fs::set_permissions(&ro_f, std::fs::Permissions::from_mode(0o444)).unwrap();
    let t0 = std::fs::metadata(&ro_f).unwrap().modified().unwrap();
    assert!(!touch_path_mtime(
        &ro_f,
        t0 + std::time::Duration::from_secs(59),
        std::time::Duration::from_secs(60),
    ));
    assert!(touch_path_mtime(
        &ro_f,
        t0 + std::time::Duration::from_secs(60),
        std::time::Duration::from_secs(60),
    ));
    let t1 = std::fs::metadata(&ro_f).unwrap().modified().unwrap();
    assert!(t1 >= t0 + std::time::Duration::from_secs(60));

    // 4. End-to-end materialize_workspace with fresh 0o444 blobs achieves real hardlinks.
    let cas_dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(cas_dir.path()).unwrap());
    let data_a = b"0123456789"; // 10 bytes
    let hex_a = sumex_core::cas::sha256_hex(data_a);
    l1.put_verified(&hex_a, data_a).unwrap();

    let ovl_svc = WorkerNodeServiceImpl::new(
        "w-ovl-var".into(),
        Arc::new(sumex_runner::OverlayIsolatedRunner),
        l1.clone(),
        2,
    );
    let req_ovl = pb::ExecuteRemoteStepRequest {
        run_id: "r1".into(),
        workspace_token: "t1".into(),
        control_plane_endpoint: String::new(),
        files: vec![
            pb::WorkspaceFileEntry {
                path: "ro.txt".into(),
                sha256: hex_a.clone(),
                mode: 0o444,
                symlink_target: String::new(),
            },
            pb::WorkspaceFileEntry {
                path: "rx.sh".into(),
                sha256: hex_a.clone(),
                mode: 0o555,
                symlink_target: String::new(),
            },
            pb::WorkspaceFileEntry {
                path: "rw.rs".into(),
                sha256: hex_a.clone(),
                mode: 0o644,
                symlink_target: String::new(),
            },
            pb::WorkspaceFileEntry {
                path: "exec.sh".into(),
                sha256: hex_a.clone(),
                mode: 0o755,
                symlink_target: String::new(),
            },
            pb::WorkspaceFileEntry {
                path: "priv.key".into(),
                sha256: hex_a.clone(),
                mode: 0o600,
                symlink_target: String::new(),
            },
        ],
        step_spec_json: "{}".into(),
        ..Default::default()
    };
    let (ovl_ws, hits, fetched) = ovl_svc.materialize_workspace(&req_ovl).await.unwrap();
    assert_eq!(hits, 5);
    assert_eq!(fetched, 0);
    let canon_a = l1.object_path(&hex_a).unwrap();
    let shard_a = canon_a.parent().unwrap();
    let var_555 = shard_a.join(format!("{hex_a}.m555"));
    let var_644 = shard_a.join(format!("{hex_a}.m644"));
    let var_755 = shard_a.join(format!("{hex_a}.m755"));
    let var_600 = shard_a.join(format!("{hex_a}.m600"));
    assert!(var_555.exists());
    assert!(var_644.exists());
    assert!(var_755.exists());
    assert!(!var_600.exists());
    assert_eq!(
        std::fs::metadata(ovl_ws.path().join("ro.txt"))
            .unwrap()
            .ino(),
        std::fs::metadata(&canon_a).unwrap().ino()
    );
    assert_eq!(
        std::fs::metadata(ovl_ws.path().join("rx.sh"))
            .unwrap()
            .ino(),
        std::fs::metadata(&var_555).unwrap().ino()
    );
    assert_eq!(
        std::fs::metadata(ovl_ws.path().join("rw.rs"))
            .unwrap()
            .ino(),
        std::fs::metadata(&var_644).unwrap().ino()
    );
    assert_eq!(
        std::fs::metadata(ovl_ws.path().join("exec.sh"))
            .unwrap()
            .ino(),
        std::fs::metadata(&var_755).unwrap().ino()
    );
    assert_ne!(
        std::fs::metadata(ovl_ws.path().join("priv.key"))
            .unwrap()
            .ino(),
        std::fs::metadata(&canon_a).unwrap().ino()
    );
    assert_eq!(
        std::fs::metadata(ovl_ws.path().join("priv.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(std::fs::metadata(&var_644).unwrap().nlink() >= 2);
    // Reopening L1CasStore must count canonical digests only (not .m* variants).
    assert_eq!(l1.blob_count(), 1);
    assert_eq!(L1CasStore::open(cas_dir.path()).unwrap().blob_count(), 1);

    // Second overlay materialization hits existing variants cleanly.
    let (ovl_ws2, _, _) = ovl_svc.materialize_workspace(&req_ovl).await.unwrap();
    assert_eq!(
        std::fs::metadata(ovl_ws2.path().join("rw.rs"))
            .unwrap()
            .ino(),
        std::fs::metadata(&var_644).unwrap().ino()
    );

    // LocalIsolatedRunner copies all modes (including 0o444 & 0o555) without creating variants.
    let data_b = b"abcdefghij"; // 10 bytes
    let hex_b = sumex_core::cas::sha256_hex(data_b);
    l1.put_verified(&hex_b, data_b).unwrap();
    let local_svc = WorkerNodeServiceImpl::new(
        "w-loc-var".into(),
        Arc::new(LocalIsolatedRunner),
        l1.clone(),
        2,
    );
    let req_loc = pb::ExecuteRemoteStepRequest {
        run_id: "r2".into(),
        workspace_token: "t2".into(),
        control_plane_endpoint: String::new(),
        files: vec![
            pb::WorkspaceFileEntry {
                path: "ro.txt".into(),
                sha256: hex_b.clone(),
                mode: 0o444,
                symlink_target: String::new(),
            },
            pb::WorkspaceFileEntry {
                path: "rx.sh".into(),
                sha256: hex_b.clone(),
                mode: 0o555,
                symlink_target: String::new(),
            },
            pb::WorkspaceFileEntry {
                path: "rw.rs".into(),
                sha256: hex_b.clone(),
                mode: 0o644,
                symlink_target: String::new(),
            },
            pb::WorkspaceFileEntry {
                path: "exec.sh".into(),
                sha256: hex_b.clone(),
                mode: 0o755,
                symlink_target: String::new(),
            },
        ],
        step_spec_json: "{}".into(),
        ..Default::default()
    };
    let (loc_ws, _, _) = local_svc.materialize_workspace(&req_loc).await.unwrap();
    let canon_b = l1.object_path(&hex_b).unwrap();
    let shard_b = canon_b.parent().unwrap();
    assert_ne!(
        std::fs::metadata(loc_ws.path().join("ro.txt"))
            .unwrap()
            .ino(),
        std::fs::metadata(&canon_b).unwrap().ino()
    );
    assert_ne!(
        std::fs::metadata(loc_ws.path().join("rx.sh"))
            .unwrap()
            .ino(),
        std::fs::metadata(&canon_b).unwrap().ino()
    );
    assert!(!shard_b.join(format!("{hex_b}.m555")).exists());
    assert_ne!(
        std::fs::metadata(loc_ws.path().join("rw.rs"))
            .unwrap()
            .ino(),
        std::fs::metadata(&canon_b).unwrap().ino()
    );
    assert_ne!(
        std::fs::metadata(loc_ws.path().join("exec.sh"))
            .unwrap()
            .ino(),
        std::fs::metadata(&canon_b).unwrap().ino()
    );
    assert!(!shard_b.join(format!("{hex_b}.m644")).exists());
    assert!(!shard_b.join(format!("{hex_b}.m755")).exists());

    // 5. LRU disk quota eviction removes oldest digest group (canonical + variants together).
    let lru_dir = tempfile::tempdir().unwrap();
    let lru_cas = L1CasStore::open(lru_dir.path()).unwrap().with_max_bytes(0);
    assert_eq!(lru_cas.max_bytes(), 0);
    let b1 = b"1111111111"; // 10 bytes
    let b2 = b"2222222222"; // 10 bytes
    let b3 = b"3333333333"; // 10 bytes
    let h1 = sumex_core::cas::sha256_hex(b1);
    let h2 = sumex_core::cas::sha256_hex(b2);
    let h3 = sumex_core::cas::sha256_hex(b3);
    lru_cas.put_verified(&h1, b1).unwrap();
    lru_cas.put_verified(&h2, b2).unwrap();
    lru_cas.put_verified(&h3, b3).unwrap();
    let v1 = lru_cas
        .object_path_for_materialize(&h1, 0o644, true)
        .unwrap();
    assert!(v1.exists());
    assert_eq!(lru_cas.blob_count(), 3);
    // max_bytes == 0 is a no-op.
    assert_eq!(lru_cas.evict_lru_to_quota(), L1CasGcReport::default());

    // Set deterministic mtimes: h1 oldest, h2 middle, h3 newest (total 40 bytes across 4 files).
    let base_time =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    for (p, secs) in [
        (lru_cas.object_path(&h1).unwrap(), 100),
        (v1.clone(), 100),
        (lru_cas.object_path(&h2).unwrap(), 200),
        (lru_cas.object_path(&h3).unwrap(), 300),
    ] {
        std::fs::File::open(&p)
            .unwrap()
            .set_modified(base_time + std::time::Duration::from_secs(secs))
            .unwrap();
    }
    // Under/exact quota (40 bytes) removes nothing.
    let lru_exact = L1CasStore::open(lru_dir.path()).unwrap().with_max_bytes(40);
    assert_eq!(lru_exact.max_bytes(), 40);
    let rep_exact = lru_exact.evict_lru_to_quota();
    assert_eq!(rep_exact.bytes_before, 40);
    assert_eq!(rep_exact.bytes_after, 40);
    assert_eq!(rep_exact.entries_removed, 0);

    // Touch h1 variant newer than h2 so h2 becomes oldest!
    std::fs::File::open(&v1)
        .unwrap()
        .set_modified(base_time + std::time::Duration::from_secs(400))
        .unwrap();
    let lru_cap = L1CasStore::open(lru_dir.path()).unwrap().with_max_bytes(30);
    let rep_h2 = lru_cap.evict_lru_to_quota();
    assert_eq!(rep_h2.bytes_before, 40);
    assert_eq!(rep_h2.bytes_after, 30);
    assert_eq!(rep_h2.bytes_reclaimed, 10);
    assert_eq!(rep_h2.entries_removed, 1);
    assert!(!lru_cap.has(&h2).unwrap());
    assert!(lru_cap.has(&h1).unwrap());
    assert!(v1.exists());
    assert!(lru_cap.has(&h3).unwrap());
    assert_eq!(lru_cap.blob_count(), 2);

    // Tighter quota (15 bytes) evicts h3 (300 < 400 max(h1, v1)) leaving h1 + v1 (20) -> evicts h1 + v1 too.
    let lru_tight = L1CasStore::open(lru_dir.path()).unwrap().with_max_bytes(10);
    let rep_tight = lru_tight.evict_lru_to_quota();
    assert_eq!(rep_tight.bytes_after, 0);
    assert_eq!(rep_tight.entries_removed, 2);
    assert_eq!(lru_tight.blob_count(), 0);

    // 6. Exercise every branch of shared publish_temp_object_with helper.
    let lock = std::sync::Mutex::new(());
    let mut removed = 0usize;
    assert!(
        super::l1_cas::publish_temp_object_with(
            &lock,
            "abc",
            || Ok(()),
            || Ok(()),
            || false,
            || removed += 1,
        )
        .unwrap()
    );
    assert!(
        !super::l1_cas::publish_temp_object_with(
            &lock,
            "abc",
            || Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)),
            || Ok(()),
            || false,
            || removed += 1,
        )
        .unwrap()
    );
    assert!(
        super::l1_cas::publish_temp_object_with(
            &lock,
            "abc",
            || Err(std::io::Error::from(std::io::ErrorKind::Unsupported)),
            || Ok(()),
            || false,
            || removed += 1,
        )
        .unwrap()
    );
    assert!(
        !super::l1_cas::publish_temp_object_with(
            &lock,
            "abc",
            || Err(std::io::Error::from(std::io::ErrorKind::Unsupported)),
            || Ok(()),
            || true,
            || removed += 1,
        )
        .unwrap()
    );
    assert!(
        super::l1_cas::publish_temp_object_with(
            &lock,
            "abc",
            || Err(std::io::Error::from(std::io::ErrorKind::Unsupported)),
            || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            || false,
            || removed += 1,
        )
        .is_err()
    );
    assert!(
        !super::l1_cas::publish_temp_object_with(
            &lock,
            "abc",
            || Err(std::io::Error::from(std::io::ErrorKind::Unsupported)),
            || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            || true,
            || removed += 1,
        )
        .unwrap()
    );
    assert!(
        super::l1_cas::publish_temp_object_with(
            &lock,
            "abc",
            || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            || Ok(()),
            || false,
            || removed += 1,
        )
        .is_err()
    );
    assert!(
        !super::l1_cas::publish_temp_object_with(
            &lock,
            "abc",
            || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            || Ok(()),
            || true,
            || removed += 1,
        )
        .unwrap()
    );
    assert_eq!(removed, 8);
}

#[test]
fn issue_405_l1_cas_eviction_never_unlinks_concurrently_pinned_blob() {
    let dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(dir.path()).unwrap());
    let blob_a = b"pinned-blob-payload-aaaaaaaaaa";
    let blob_b = b"evictable-blob-payload-bbbbbbb";
    let digest_a = sumex_core::cas::sha256_hex(blob_a);
    let digest_b = sumex_core::cas::sha256_hex(blob_b);
    l1.put_verified(&digest_a, blob_a).unwrap();
    l1.put_verified(&digest_b, blob_b).unwrap();

    // Ensure `digest_a` is older so LRU always considers it first.
    let base_time =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    std::fs::File::open(l1.object_path(&digest_a).unwrap())
        .unwrap()
        .set_modified(base_time)
        .unwrap();
    std::fs::File::open(l1.object_path(&digest_b).unwrap())
        .unwrap()
        .set_modified(base_time + std::time::Duration::from_secs(100))
        .unwrap();

    let limit = blob_a.len() as u64;
    let l1_pin = Arc::clone(&l1);
    let digest_a_pin = digest_a.clone();
    let l1_evict = Arc::clone(&l1);
    let digest_b_evict = digest_b.clone();

    let pin_thread = std::thread::spawn(move || {
        for _ in 0..100 {
            let _guard = l1_pin.pin_digests(std::slice::from_ref(&digest_a_pin));
            if !l1_pin.has(&digest_a_pin).unwrap() {
                l1_pin.put_verified(&digest_a_pin, blob_a).unwrap();
                let _ = std::fs::File::open(l1_pin.object_path(&digest_a_pin).unwrap())
                    .and_then(|f| f.set_modified(base_time));
            }
            assert!(
                l1_pin.has(&digest_a_pin).unwrap(),
                "pinned digest must never be unlinked while pin guard is held"
            );
            std::thread::yield_now();
            assert!(
                l1_pin.has(&digest_a_pin).unwrap(),
                "pinned digest vanished during active pin window"
            );
        }
    });

    let evict_thread = std::thread::spawn(move || {
        for _ in 0..100 {
            l1_evict.put_verified(&digest_b_evict, blob_b).unwrap();
            let _ = l1_evict.evict_lru_to_limit(limit);
        }
    });

    pin_thread.join().unwrap();
    evict_thread.join().unwrap();

    // Deterministic check: while `digest_a` is pinned and oldest, `evict_lru_to_limit`
    // skips `digest_a` and reclaims unpinned `digest_b`.
    let _guard = l1.pin_digests(std::slice::from_ref(&digest_a));
    l1.put_verified(&digest_a, blob_a).unwrap();
    std::fs::File::open(l1.object_path(&digest_a).unwrap())
        .unwrap()
        .set_modified(base_time)
        .unwrap();
    l1.put_verified(&digest_b, blob_b).unwrap();
    std::fs::File::open(l1.object_path(&digest_b).unwrap())
        .unwrap()
        .set_modified(base_time + std::time::Duration::from_secs(200))
        .unwrap();
    let report = l1.evict_lru_to_limit(limit);
    assert!(l1.has(&digest_a).unwrap(), "pinned digest_a must remain");
    assert!(
        !l1.has(&digest_b).unwrap(),
        "unpinned digest_b should be evicted to satisfy quota"
    );
    assert_eq!(report.entries_removed, 1);
}

#[tokio::test]
async fn issue_406_fetch_blobs_does_not_evict_or_retry_non_retryable_grpc_codes() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CodeFetchRegistry {
        calls: Arc<AtomicUsize>,
        code: Arc<std::sync::Mutex<tonic::Code>>,
    }
    #[tonic::async_trait]
    impl pb::worker_registry_service_server::WorkerRegistryService for CodeFetchRegistry {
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
            self.calls.fetch_add(1, Ordering::SeqCst);
            let code = *self.code.lock().unwrap();
            Err(Status::new(code, "injected fetch_blobs error"))
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let code = Arc::new(std::sync::Mutex::new(tonic::Code::InvalidArgument));
    let reg = CodeFetchRegistry {
        calls: Arc::clone(&calls),
        code: Arc::clone(&code),
    };
    let cp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", cp_listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(cp_listener);
        let _ = Server::builder()
            .add_service(pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg))
            .serve_with_incoming(incoming)
            .await;
    });

    let w_dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc =
        WorkerNodeServiceImpl::new("code-filter-w".into(), Arc::new(LocalIsolatedRunner), l1, 1);
    let digest = format!("sha256:{}", "a".repeat(64));
    let mk_req = || pb::ExecuteRemoteStepRequest {
        run_id: "r".into(),
        workspace_token: "t".into(),
        control_plane_endpoint: cp_url.clone(),
        files: vec![pb::WorkspaceFileEntry {
            path: "missing.bin".into(),
            sha256: digest.clone(),
            mode: 0o644,
            symlink_target: String::new(),
        }],
        step_spec_json: serde_json::to_string(&mk_test_step("s", vec!["true"])).unwrap(),
        ..Default::default()
    };

    for non_retryable in [
        tonic::Code::InvalidArgument,
        tonic::Code::PermissionDenied,
        tonic::Code::NotFound,
        tonic::Code::Unauthenticated,
    ] {
        calls.store(0, Ordering::SeqCst);
        *code.lock().unwrap() = non_retryable;
        let err = pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
            &w_svc,
            Request::new(mk_req()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), non_retryable);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "non-retryable code {non_retryable:?} must not retry"
        );
        assert!(
            w_svc
                .control_plane_clients
                .lock()
                .await
                .contains_key(&cp_url),
            "non-retryable code {non_retryable:?} must not evict pooled channel"
        );
    }

    // Transient `Unavailable` must evict and retry once (2 calls total).
    calls.store(0, Ordering::SeqCst);
    *code.lock().unwrap() = tonic::Code::Unavailable;
    let err = pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
        &w_svc,
        Request::new(mk_req()),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(
        !w_svc
            .control_plane_clients
            .lock()
            .await
            .contains_key(&cp_url),
        "retryable Unavailable must evict pooled channel"
    );

    server.abort();
}
