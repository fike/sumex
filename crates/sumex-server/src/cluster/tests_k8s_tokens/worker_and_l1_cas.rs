// SPDX-License-Identifier: Apache-2.0

use super::*;

#[cfg(unix)]
#[tokio::test]
async fn issue_165_red_l1_cas_readonly_and_worker_outputs_and_drain_and_hybrid_offload() {
    use std::os::unix::fs::PermissionsExt;

    // 1. P0-4: L1CasStore::put_verified sets blob permissions to 0o444.
    let dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(dir.path()).unwrap());
    let data = b"l1-readonly-blob-165";
    let hex = sumex_core::cas::sha256_hex(data);
    l1.put_verified(&hex, data).unwrap();
    let obj_mode = std::fs::metadata(l1.object_path(&hex).unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        obj_mode, 0o444,
        "L1 CAS blob must be stored read-only 0o444"
    );

    // Concurrent put_verified of identical blob must not double-count blob_count.
    let conc_dir = tempfile::tempdir().unwrap();
    let conc_l1 = Arc::new(L1CasStore::open(conc_dir.path()).unwrap());
    let conc_data: &'static [u8] = b"l1-concurrent-put-verified-201";
    let conc_hex = sumex_core::cas::sha256_hex(conc_data);
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let l1_c = Arc::clone(&conc_l1);
        let bar = Arc::clone(&barrier);
        let hx = conc_hex.clone();
        handles.push(std::thread::spawn(move || {
            bar.wait();
            l1_c.put_verified(&hx, conc_data).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(conc_l1.blob_count(), 1);
    assert_eq!(conc_l1.get(&conc_hex).unwrap(), conc_data);
    let conc_mode = std::fs::metadata(conc_l1.object_path(&conc_hex).unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(conc_mode, 0o444);

    // 2. P0-3: execute_remote_step must NOT collect declared outputs when exit_code != 0.
    let worker_svc = Arc::new(WorkerNodeServiceImpl::new(
        "w-fail-out".into(),
        Arc::new(LocalIsolatedRunner),
        l1.clone(),
        1,
    ));
    let mut fail_step = mk_step(
        "fail-out",
        vec![
            "sh",
            "-c",
            "mkdir -p dist && echo bad > dist/out.txt && exit 1",
        ],
    );
    fail_step.outputs = vec!["dist/**".into()];
    let fail_resp = pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
        worker_svc.as_ref(),
        Request::new(pb::ExecuteRemoteStepRequest {
            run_id: "r1".into(),
            workspace_token: "ws1".into(),
            control_plane_endpoint: String::new(),
            files: vec![],
            step_spec_json: serde_json::to_string(&fail_step).unwrap(),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .into_inner();
    assert_ne!(fail_resp.exit_code, 0);
    assert!(
        fail_resp.output_files.is_empty() && fail_resp.output_blobs.is_empty(),
        "failed step must never collect declared outputs"
    );

    // 3. P2: execute_remote_step re-checks is_draining() right after slot_sem.acquire().await.
    let slow_step = mk_step("slow", vec!["sleep", "0.2"]);
    let svc_c1 = worker_svc.clone();
    let t_hold = tokio::spawn(async move {
        pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
            svc_c1.as_ref(),
            Request::new(pb::ExecuteRemoteStepRequest {
                run_id: "r-hold".into(),
                workspace_token: "ws-hold".into(),
                control_plane_endpoint: String::new(),
                files: vec![],
                step_spec_json: serde_json::to_string(&slow_step).unwrap(),
                ..Default::default()
            }),
        )
        .await
    });
    for _ in 0..50 {
        if worker_svc.active_slots_count() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let fast_step = mk_step("queued-drain", vec!["echo", "should-not-run"]);
    let svc_c2 = worker_svc.clone();
    let t_queued = tokio::spawn(async move {
        pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
            svc_c2.as_ref(),
            Request::new(pb::ExecuteRemoteStepRequest {
                run_id: "r-q".into(),
                workspace_token: "ws-q".into(),
                control_plane_endpoint: String::new(),
                files: vec![],
                step_spec_json: serde_json::to_string(&fast_step).unwrap(),
                ..Default::default()
            }),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    worker_svc.start_drain();
    let _ = t_hold.await.unwrap().unwrap();
    let queued_res = t_queued.await.unwrap().unwrap_err();
    assert_eq!(
        queued_res.code(),
        tonic::Code::Unavailable,
        "queued step must fail with Unavailable when worker drains during semaphore wait"
    );

    // 4. P1: HybridSpilloverRunner offloads HIGH-risk Auto isolation to Pool A when Pool B is None.
    let cas = CasStore::open(dir.path().join("cp_cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "pool-a-1".into(),
        endpoint: "http://127.0.0.1:59999".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 1,
        capacity_vcpus: 4,
        capacity_memory_mb: 2048,
        boot_nonce: String::new(),
    });
    struct FailIfLocalRunner;
    #[async_trait]
    impl SandboxRunner for FailIfLocalRunner {
        fn backend_name(&self) -> &'static str {
            "local_forbidden"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            panic!("HIGH-risk Auto step executed locally instead of Pool A");
        }
    }
    struct MockPoolARunner;
    #[async_trait]
    impl SandboxRunner for MockPoolARunner {
        fn backend_name(&self) -> &'static str {
            "remote_pool_a_mock"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: b"pool-a-ok".to_vec(),
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "remote_pool_a_mock".into(),
                worker_id: Some("pool-a-1".into()),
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
    let hybrid = HybridSpilloverRunner::new(
        Arc::new(FailIfLocalRunner),
        Arc::new(MockPoolARunner),
        None,
        registry,
        HybridSpilloverConfig {
            local_slots: 4,
            local_vcpus: 4,
            pool: "warm".into(),
            queue_for_autoscaler: false,
        },
    );
    let auto_step = mk_step("fork-pr-auto", vec!["true"]);
    let high_ctx = StepDispatchContext {
        repo_id: "org/fork".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let out = hybrid
        .execute_step_with_context(dir.path(), &auto_step, &high_ctx)
        .await
        .unwrap();
    assert_eq!(out.runner_backend, "remote_pool_a_mock");
}

#[cfg(unix)]
#[tokio::test]
async fn issue_165_write_back_validates_outputs_unlinks_hardlinks_caps_size_and_fences_generation()
{
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // 1. P0-3: write_back_outputs rejects non-zero exit_code, empty step.outputs, and undeclared paths atomically.
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    let good_data = b"compiled-artifact";
    let good_sha = hex::encode(Sha256::digest(good_data));
    let evil_data = b"fn main() { panic!(\"pwn\"); }";
    let evil_sha = hex::encode(Sha256::digest(evil_data));

    let mut step_empty = mk_step("empty-outs", vec!["true"]);
    step_empty.outputs = vec![];
    let empty_err = write_back_outputs(
        &ws,
        &step_empty,
        0,
        &[pb::WorkspaceFileEntry {
            path: "build.rs".into(),
            sha256: evil_sha.clone(),
            mode: 0o644,
            symlink_target: String::new(),
        }],
        &[pb::BlobChunk {
            sha256: evil_sha.clone(),
            data: evil_data.to_vec(),
        }],
    )
    .unwrap_err();
    assert!(
        empty_err
            .to_string()
            .contains("refusing remote output write-back")
    );
    assert!(!ws.join("build.rs").exists());

    let mut step_dist = mk_step("dist-outs", vec!["true"]);
    step_dist.outputs = vec!["dist/*.bin".into()];
    let fail_err = write_back_outputs(
        &ws,
        &step_dist,
        1,
        &[pb::WorkspaceFileEntry {
            path: "dist/app.bin".into(),
            sha256: good_sha.clone(),
            mode: 0o755,
            symlink_target: String::new(),
        }],
        &[pb::BlobChunk {
            sha256: good_sha.clone(),
            data: good_data.to_vec(),
        }],
    )
    .unwrap_err();
    assert!(fail_err.to_string().contains("exit_code=1"));
    assert!(!ws.join("dist/app.bin").exists());

    // Mixed [valid, undeclared] must reject BEFORE writing even the valid entry.
    let undecl_err = write_back_outputs(
        &ws,
        &step_dist,
        0,
        &[
            pb::WorkspaceFileEntry {
                path: "dist/app.bin".into(),
                sha256: good_sha.clone(),
                mode: 0o755,
                symlink_target: String::new(),
            },
            pb::WorkspaceFileEntry {
                path: "build.rs".into(),
                sha256: evil_sha.clone(),
                mode: 0o644,
                symlink_target: String::new(),
            },
        ],
        &[
            pb::BlobChunk {
                sha256: good_sha.clone(),
                data: good_data.to_vec(),
            },
            pb::BlobChunk {
                sha256: evil_sha,
                data: evil_data.to_vec(),
            },
        ],
    )
    .unwrap_err();
    assert!(undecl_err.to_string().contains("undeclared remote output"));
    assert!(!ws.join("dist/app.bin").exists());
    assert!(!ws.join("build.rs").exists());

    // 2. P0-4: write_back_outputs unlinks existing hardlinked file before writing so lowerdir/CAS inode stays intact.
    let lower_dir = dir.path().join("lower");
    std::fs::create_dir_all(&lower_dir).unwrap();
    let cas_src = lower_dir.join("seed.bin");
    std::fs::write(&cas_src, b"original-lowerdir-bytes").unwrap();
    std::fs::set_permissions(&cas_src, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::create_dir_all(ws.join("dist")).unwrap();
    let ws_out = ws.join("dist/app.bin");
    std::fs::hard_link(&cas_src, &ws_out).unwrap();
    let orig_ino = std::fs::metadata(&cas_src).unwrap().ino();

    write_back_outputs(
        &ws,
        &step_dist,
        0,
        &[pb::WorkspaceFileEntry {
            path: "dist/app.bin".into(),
            sha256: good_sha.clone(),
            mode: 0o755,
            symlink_target: String::new(),
        }],
        &[pb::BlobChunk {
            sha256: good_sha,
            data: good_data.to_vec(),
        }],
    )
    .unwrap();
    assert_eq!(std::fs::read(&cas_src).unwrap(), b"original-lowerdir-bytes");
    assert_eq!(std::fs::read(&ws_out).unwrap(), good_data);
    assert_ne!(std::fs::metadata(&ws_out).unwrap().ino(), orig_ino);

    // 3. P0-3: collect_declared_outputs_with_limit rejects oversized outputs cleanly.
    let big_ws = dir.path().join("big_ws");
    std::fs::create_dir_all(big_ws.join("dist")).unwrap();
    std::fs::write(big_ws.join("dist/large.bin"), vec![0xAAu8; 2048]).unwrap();
    let cap_err =
        collect_declared_outputs_with_limit(&big_ws, &["dist/**".into()], 1024).unwrap_err();
    assert_eq!(cap_err.code(), tonic::Code::ResourceExhausted);

    // 4. P2: deregister_worker_if_generation ignores stale generation and evicts matching generation.
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-fence".into(),
        endpoint: "http://127.0.0.1:54001".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: String::new(),
    });
    let lease_gen1 = registry
        .acquire_worker_slot("warm", "org/repo", Duration::from_secs(1))
        .await
        .unwrap();
    let gen1 = lease_gen1.generation;
    // Worker restarts on new endpoint -> generation increments.
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-fence".into(),
        endpoint: "http://127.0.0.1:54002".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: String::new(),
    });
    assert!(!registry.deregister_worker_if_generation("w-fence", gen1));
    assert_eq!(registry.active_worker_count("warm"), 1);

    let lease_gen2 = registry
        .acquire_worker_slot("warm", "org/repo", Duration::from_secs(1))
        .await
        .unwrap();
    let gen2 = lease_gen2.generation;
    assert_ne!(gen1, gen2);
    assert!(registry.deregister_worker_if_generation("w-fence", gen2));
    assert_eq!(registry.active_worker_count("warm"), 0);
    drop(lease_gen1);
    drop(lease_gen2);
}

#[tokio::test]
async fn issue_200_fetch_blobs_blocks_symlink_swap_toctou_and_oversized_and_isolates_hybrid() {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas.clone(), 30_000));

    // 1. Symlink swap attack must return PermissionDenied and never leak target bytes.
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let outside_file = dir.path().join("outside-host-data.txt");
    let outside_bytes = b"outside-private-payload";
    std::fs::write(&outside_file, outside_bytes).unwrap();
    let orig_bytes = b"original-workspace-content";
    let orig_hex = hex::encode(Sha256::digest(orig_bytes));
    let tracked = ws.join("a.txt");
    std::fs::write(&tracked, orig_bytes).unwrap();
    let mut by_hash = HashMap::new();
    by_hash.insert(orig_hex.clone(), tracked.clone());
    let _guard = registry.register_workspace_confined("ws_sym".into(), &ws, by_hash);

    #[cfg(unix)]
    {
        std::fs::remove_file(&tracked).unwrap();
        std::os::unix::fs::symlink(&outside_file, &tracked).unwrap();
        let err = registry
            .fetch_blobs("ws_sym", std::slice::from_ref(&orig_hex))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied, "got {err:?}");
        assert!(!err.message().contains("outside-private-payload"));
        std::fs::remove_file(&tracked).unwrap();
    }

    // 2. Content mutation TOCTOU falls back to immutable CAS (never transmits tampered bytes).
    std::fs::write(&tracked, b"tampered-after-registration").unwrap();
    let miss_err = registry
        .fetch_blobs("ws_sym", std::slice::from_ref(&orig_hex))
        .await
        .unwrap_err();
    assert_eq!(miss_err.code(), tonic::Code::NotFound);

    cas.put_blob(orig_bytes).await.unwrap();
    let chunks = registry
        .fetch_blobs("ws_sym", std::slice::from_ref(&orig_hex))
        .await
        .unwrap();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].data, orig_bytes);

    // 3. Oversized blob growth fails closed with ResourceExhausted.
    let big_bytes = vec![0x42u8; MAX_SINGLE_FETCH_BLOB_BYTES + 16];
    std::fs::write(&tracked, &big_bytes).unwrap();
    let cap_err = registry
        .fetch_blobs("ws_sym", std::slice::from_ref(&orig_hex))
        .await
        .unwrap_err();
    assert_eq!(cap_err.code(), tonic::Code::ResourceExhausted);

    // 4. HybridSpilloverRunner isolates local_isolated steps when a remote worker is active.
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-iso".into(),
        endpoint: "http://127.0.0.1:54111".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: String::new(),
    });
    let hybrid_ws = dir.path().join("hybrid_ws");
    std::fs::create_dir_all(&hybrid_ws).unwrap();
    std::fs::write(hybrid_ws.join("seed.txt"), b"seed").unwrap();
    let hybrid = HybridSpilloverRunner::new(
        Arc::new(sumex_runner::LocalIsolatedRunner),
        Arc::new(sumex_runner::LocalIsolatedRunner),
        None,
        registry.clone(),
        HybridSpilloverConfig {
            local_slots: 2,
            local_vcpus: 2,
            pool: "warm".into(),
            queue_for_autoscaler: false,
        },
    );
    let step = StepSpec {
        id: "hyb-local".into(),
        name: None,
        stage: sumex_core::Stage::PrePr,
        command: vec![
            "sh".into(),
            "-c".into(),
            "echo dirty > scratch.txt && echo kept > out.txt".into(),
        ],
        commands: vec![],
        workdir: ".".into(),
        depends_on: vec![],
        inputs: vec![],
        interface_inputs: vec![],
        outputs: vec!["out.txt".into()],
        env_allowlist: vec![],
        env: Default::default(),
        cache_policy: sumex_core::CachePolicy::Disabled,
        ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
        flakiness: sumex_core::FlakinessConfig::default(),
        resources: sumex_core::ResourceLimits::default(),
        distiller: sumex_core::DistillerKind::Auto,
        isolation: sumex_core::IsolationTier::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    let out = hybrid.execute_step(&hybrid_ws, &step).await.unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(
        !hybrid_ws.join("scratch.txt").exists(),
        "undeclared local mutation leaked into shared workspace_root"
    );
    assert_eq!(
        std::fs::read_to_string(hybrid_ws.join("out.txt")).unwrap(),
        "kept\n"
    );
}

#[cfg(unix)]
#[test]
fn issue_204_l1_cas_sweep_stale_artifacts_reaps_orphans_and_skips_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let store = L1CasStore::open(dir.path().join("worker")).unwrap();
    let old_time = std::time::SystemTime::now() - Duration::from_secs(600);

    let ws_dir = store.workspaces_dir();
    let stale_ws = ws_dir.join("step-old");
    let fresh_ws = ws_dir.join("step-fresh");
    let real_target = dir.path().join("real-ws");
    std::fs::create_dir_all(&stale_ws).unwrap();
    let ro_sub = stale_ws.join("go-mod");
    std::fs::create_dir_all(&ro_sub).unwrap();
    let ro_file = ro_sub.join("mod.txt");
    std::fs::write(&ro_file, b"ro").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&ro_sub, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    std::fs::create_dir_all(&fresh_ws).unwrap();
    std::fs::create_dir_all(&real_target).unwrap();
    let ws_link = ws_dir.join("step-link");
    std::os::unix::fs::symlink(&real_target, &ws_link).unwrap();
    std::fs::File::open(&stale_ws)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    let shard = store.objects_dir.join("ab");
    std::fs::create_dir_all(&shard).unwrap();
    let stale_tmp = shard.join("deadbeef.tmp.1");
    let live_blob = shard.join("deadbeef");
    let fresh_tmp = shard.join("feedface.tmp.2");
    let victim = dir.path().join("victim.tmp.3");
    std::fs::write(&stale_tmp, b"partial").unwrap();
    std::fs::write(&live_blob, b"complete").unwrap();
    std::fs::write(&fresh_tmp, b"active").unwrap();
    std::fs::write(&victim, b"keep").unwrap();
    let tmp_link = shard.join("evil.tmp.4");
    std::os::unix::fs::symlink(&victim, &tmp_link).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale_tmp)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    assert_eq!(store.sweep_stale_artifacts(Duration::from_secs(60)), (1, 1));
    assert!(!stale_ws.exists());
    assert!(fresh_ws.exists());
    assert!(ws_link.symlink_metadata().is_ok());
    assert!(real_target.exists());
    assert!(!stale_tmp.exists());
    assert!(live_blob.exists());
    assert!(fresh_tmp.exists());
    assert!(victim.exists());
    assert!(tmp_link.symlink_metadata().is_ok());
}

#[cfg(unix)]
#[test]
fn issue_453_l1_cas_sweep_reaps_stale_svc_snap_outside_tmp() {
    let dir = tempfile::tempdir().unwrap();
    let store = L1CasStore::open(dir.path().join("worker")).unwrap();
    let ws_dir = store.workspaces_dir();

    let mut exited = std::process::Command::new("true").spawn().unwrap();
    let dead_pid = exited.id();
    let _ = exited.wait().unwrap();

    let dead_snap = ws_dir.join("sumex-svc-snap-dead");
    let live_snap = ws_dir.join("sumex-svc-snap-live");
    std::fs::create_dir_all(&dead_snap).unwrap();
    std::fs::create_dir_all(&live_snap).unwrap();
    std::fs::write(
        dead_snap.join(".sumex-owner-pid"),
        format!("owner_pid={dead_pid}\nowner_starttime=1\n"),
    )
    .unwrap();
    sumex_runner::write_owner_pid_marker(&live_snap);

    assert_eq!(store.sweep_stale_artifacts(Duration::from_secs(60)), (0, 0));
    assert!(!dead_snap.exists());
    assert!(live_snap.exists());
}

#[tokio::test]
async fn issue_225_remote_worker_receives_step_diff_and_rejects_invalid_or_oversized() {
    let cas_dir = tempfile::tempdir().unwrap();
    let w_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("src.rs"), "pub fn ok() {}\n").unwrap();

    let cas = CasStore::open(cas_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "w-diff".into(),
        Arc::new(LocalIsolatedRunner),
        l1,
        2,
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://{}", listener.local_addr().unwrap());
    let w_srv = w_svc.clone();
    let srv = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_srv))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await;
    });

    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-diff".into(),
        endpoint: ep,
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "n1".into(),
    });

    let reg_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_url = format!("http://{}", reg_listener.local_addr().unwrap());
    let reg_svc = WorkerRegistryGrpcService::new(registry.clone());
    let reg_srv = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(
                pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(reg_listener))
            .await;
    });

    let runner = RemoteWorkerPoolRunner::new(registry, "warm", cp_url)
        .with_no_worker_timeout(Duration::from_secs(2))
        .with_queue_timeout(Duration::from_secs(5));
    let diff_text = "diff --git a/src.rs b/src.rs\n+++ b/src.rs\n@@ -1 +1 @@\n-old\n+new\n";
    let mut step = mk_step(
        "check-diff",
        vec!["sh", "-c", "cat \"${SUMEX_DIFF_FILE:-MISSING}\""],
    );
    step.env_allowlist = vec![sumex_runner::STEP_DIFF_ENV_VAR.into()];
    let ctx = StepDispatchContext {
        repo_id: "org/diff".into(),
        step_diff: Some(Arc::new(diff_text.to_string())),
        ..Default::default()
    };
    let out = runner
        .execute_step_with_context(ws_dir.path(), &step, &ctx)
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&out.stdout), diff_text);

    // Without allowlist, SUMEX_DIFF_FILE is not sent or materialized on worker.
    let no_allow = mk_step(
        "no-diff",
        vec!["sh", "-c", "printf '%s' \"${SUMEX_DIFF_FILE:-MISSING}\""],
    );
    let out_missing = runner
        .execute_step_with_context(ws_dir.path(), &no_allow, &ctx)
        .await
        .unwrap();
    assert_eq!(out_missing.stdout, b"MISSING");

    // Exact boundary (MAX_STEP_DIFF_BYTES) is accepted by both client encoder and server RPC handler.
    let exact_ctx = StepDispatchContext {
        step_diff: Some(Arc::new("a".repeat(sumex_runner::MAX_STEP_DIFF_BYTES))),
        ..Default::default()
    };
    let (encoded, has_diff) = super::manifest::encode_step_diff_for_rpc(&step, &exact_ctx).unwrap();
    assert!(has_diff);
    assert_eq!(encoded.len(), sumex_runner::MAX_STEP_DIFF_BYTES);
    let exact_step = mk_step("exact-diff", vec!["true"]);
    let exact_resp = pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
        w_svc.as_ref(),
        Request::new(pb::ExecuteRemoteStepRequest {
            run_id: "r-exact".into(),
            workspace_token: "ws-exact".into(),
            control_plane_endpoint: String::new(),
            files: vec![],
            step_spec_json: serde_json::to_string(&exact_step).unwrap(),
            unified_diff: vec![b'x'; sumex_runner::MAX_STEP_DIFF_BYTES],
            has_unified_diff: false,
            repo_id: String::new(),
            ..Default::default()
        }),
    )
    .await
    .unwrap()
    .into_inner();
    assert_eq!(exact_resp.exit_code, 0);

    // Oversized diff rejected on both client encoder and server RPC handler.
    let huge_ctx = StepDispatchContext {
        step_diff: Some(Arc::new("a".repeat(sumex_runner::MAX_STEP_DIFF_BYTES + 1))),
        ..Default::default()
    };
    assert!(
        super::manifest::encode_step_diff_for_rpc(&step, &huge_ctx)
            .unwrap_err()
            .to_string()
            .contains("exceeds")
    );
    let huge_err = pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
        w_svc.as_ref(),
        Request::new(pb::ExecuteRemoteStepRequest {
            run_id: "r-big".into(),
            workspace_token: "ws-big".into(),
            control_plane_endpoint: String::new(),
            files: vec![],
            step_spec_json: serde_json::to_string(&step).unwrap(),
            unified_diff: vec![b'x'; sumex_runner::MAX_STEP_DIFF_BYTES + 1],
            has_unified_diff: true,
            repo_id: String::new(),
            ..Default::default()
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(huge_err.code(), tonic::Code::ResourceExhausted);

    // Invalid UTF-8 diff rejected cleanly with InvalidArgument.
    let bad_utf8_err = pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
        w_svc.as_ref(),
        Request::new(pb::ExecuteRemoteStepRequest {
            run_id: "r-bad".into(),
            workspace_token: "ws-bad".into(),
            control_plane_endpoint: String::new(),
            files: vec![],
            step_spec_json: serde_json::to_string(&step).unwrap(),
            unified_diff: vec![0xff, 0xfe],
            has_unified_diff: true,
            repo_id: String::new(),
            ..Default::default()
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_utf8_err.code(), tonic::Code::InvalidArgument);

    reg_srv.abort();
    srv.abort();
}

#[tokio::test]
async fn issue_239_grpc_server_timeout_and_remote_step_timeout_diagnostics() {
    const {
        assert!(GRPC_SERVER_RPC_TIMEOUT.as_secs() > MAX_EXECUTE_RPC_TIMEOUT.as_secs());
        assert!(
            GRPC_SERVER_RPC_TIMEOUT.as_secs()
                >= MAX_EXECUTE_RPC_TIMEOUT.as_secs() + DEFAULT_EXECUTE_RPC_OVERHEAD.as_secs()
        );
    }
    // Behaviorally prove apply_grpc_server_defaults is NOT Server::default():
    // concurrency_limit_per_connection(64) holds the 65th concurrent RPC until a slot frees.
    struct HoldPingSvc {
        entered: Arc<std::sync::atomic::AtomicUsize>,
        gate: Arc<tokio::sync::Notify>,
        release_rx: tokio::sync::watch::Receiver<bool>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for HoldPingSvc {
        async fn ping(
            &self,
            _request: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            if self
                .entered
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
                + 1
                == 64
            {
                self.gate.notify_one();
            }
            let _ = self.release_rx.clone().wait_for(|&r| r).await;
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "hold".into(),
                backend: "mock".into(),
                kernel_release: "test".into(),
                ready: true,
                max_slots: 0,
            }))
        }
        async fn execute_remote_step(
            &self,
            _request: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
    }
    let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let (release_tx, release_rx) = tokio::sync::watch::channel(false);
    let hold_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_ep = format!("http://{}", hold_listener.local_addr().unwrap());
    let hold_svc = HoldPingSvc {
        entered: entered.clone(),
        gate: gate.clone(),
        release_rx,
    };
    let hold_srv = tokio::spawn(async move {
        let _ = apply_grpc_server_defaults(tonic::transport::Server::builder())
            .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(hold_svc))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(
                hold_listener,
            ))
            .await;
    });
    let hold_ch = configure_grpc_endpoint(&hold_ep, Duration::from_secs(5))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut hold_tasks = Vec::new();
    for _ in 0..65 {
        let mut c = pb::worker_node_service_client::WorkerNodeServiceClient::new(hold_ch.clone());
        hold_tasks.push(tokio::spawn(async move {
            c.ping(pb::WorkerPingRequest {}).await
        }));
    }
    tokio::time::timeout(Duration::from_secs(2), gate.notified())
        .await
        .expect("64 concurrent pings must enter");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        entered.load(std::sync::atomic::Ordering::Acquire),
        64,
        "apply_grpc_server_defaults must cap concurrent RPCs per connection at 64"
    );
    let _ = release_tx.send(true);
    for t in hold_tasks {
        t.await.unwrap().unwrap();
    }
    hold_srv.abort();

    let step_to = format_remote_step_rpc_error(
        "pool_a",
        "http://w1:50052",
        "test-mut",
        50,
        Duration::from_millis(80),
        &Status::deadline_exceeded("step 'test-mut' timed out after 50ms"),
    );
    assert_eq!(
        step_to.to_string(),
        "remote runner error: pool_a worker 'http://w1:50052': step 'test-mut' timed out after 50ms"
    );

    let rpc_to = format_remote_step_rpc_error(
        "pool_a",
        "http://w1:50052",
        "test-mutation-diff",
        1_800_000,
        Duration::from_millis(1_830_000),
        &Status::deadline_exceeded("Timeout expired"),
    );
    assert!(rpc_to.to_string().contains("exceeded gRPC RPC timeout"));
    assert!(rpc_to.to_string().contains("1830000ms"));
    assert!(rpc_to.to_string().contains("step timeout_ms=1800000"));
    assert!(rpc_to.to_string().contains("step 'test-mutation-diff'"));

    let raw_to = format_remote_step_rpc_error(
        "pool_b",
        "claim-1",
        "deny-check",
        120_000,
        Duration::from_millis(150_000),
        &Status::cancelled("timeout expired"),
    );
    assert!(raw_to.to_string().contains("pool_b worker 'claim-1'"));
    assert!(raw_to.to_string().contains("exceeded gRPC RPC timeout"));

    let non_to = format_remote_step_rpc_error(
        "pool_b",
        "claim-1",
        "deny-check",
        120_000,
        Duration::from_millis(150_000),
        &Status::internal("boom"),
    );
    assert_eq!(
        non_to.to_string(),
        "remote runner error: pool_b worker 'claim-1': boom"
    );

    // End-to-end: WorkerNodeServiceImpl preserves DeadlineExceeded and RemoteWorkerPoolRunner enriches it.
    let srv_dir = tempfile::tempdir().unwrap();
    let w_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let l1 = Arc::new(L1CasStore::open(w_dir.path()).unwrap());
    let w_svc = Arc::new(WorkerNodeServiceImpl::new(
        "w-to".into(),
        Arc::new(LocalIsolatedRunner),
        l1,
        2,
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://{}", listener.local_addr().unwrap());
    let w_svc_srv = w_svc.clone();
    let srv = tokio::spawn(async move {
        let _ = apply_grpc_server_defaults(tonic::transport::Server::builder())
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc_srv),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await;
    });

    let mut slow_step = mk_step("sleep-step", vec!["sh", "-c", "sleep 2"]);
    slow_step.resources.timeout_ms = 50;
    let direct_err = pb::worker_node_service_server::WorkerNodeService::execute_remote_step(
        w_svc.as_ref(),
        Request::new(pb::ExecuteRemoteStepRequest {
            run_id: "r-to".into(),
            workspace_token: "ws-to".into(),
            control_plane_endpoint: String::new(),
            files: vec![],
            step_spec_json: serde_json::to_string(&slow_step).unwrap(),
            unified_diff: vec![],
            has_unified_diff: false,
            repo_id: String::new(),
            ..Default::default()
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(direct_err.code(), tonic::Code::DeadlineExceeded);
    assert!(direct_err.message().contains("timed out after"));

    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-to".into(),
        endpoint: ep.clone(),
        pool: "warm".into(),
        backend: "local_isolated".into(),
        max_slots: 2,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "n-to".into(),
    });
    let runner = RemoteWorkerPoolRunner::new(registry, "warm", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_secs(2))
        .with_queue_timeout(Duration::from_secs(5));
    let remote_err = runner
        .execute_step_with_context(
            ws_dir.path(),
            &slow_step,
            &StepDispatchContext {
                repo_id: "org/to".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    let remote_msg = remote_err.to_string();
    assert!(remote_msg.contains(&format!("pool_a worker '{ep}':")));
    assert!(remote_msg.contains("sleep-step"));
    assert!(remote_msg.contains("timed out after"));

    srv.abort();
}

#[tokio::test]
async fn issue_485_pool_a_bounded_step_timeout_retries_once_on_healthy_peer() {
    use crate::cluster::remote_runner::{
        POOL_A_TIMEOUT_PEER_RETRY_MAX_STEP_TIMEOUT_MS, should_retry_pool_a_timeout_on_peer,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Pure boundary matrix for should_retry_pool_a_timeout_on_peer.
    let mut pre = mk_step("deny", vec!["true"]);
    pre.stage = Stage::PrePr;
    pre.resources.timeout_ms = POOL_A_TIMEOUT_PEER_RETRY_MAX_STEP_TIMEOUT_MS;
    assert!(should_retry_pool_a_timeout_on_peer(&pre, true, 0));
    assert!(!should_retry_pool_a_timeout_on_peer(&pre, false, 0));
    assert!(!should_retry_pool_a_timeout_on_peer(&pre, true, 1));
    pre.resources.timeout_ms = POOL_A_TIMEOUT_PEER_RETRY_MAX_STEP_TIMEOUT_MS + 1;
    assert!(!should_retry_pool_a_timeout_on_peer(&pre, true, 0));
    pre.resources.timeout_ms = 120_000;
    pre.stage = Stage::PostMerge;
    assert!(!should_retry_pool_a_timeout_on_peer(&pre, true, 0));
    pre.stage = Stage::Release;
    assert!(!should_retry_pool_a_timeout_on_peer(&pre, true, 0));

    #[derive(Clone)]
    struct TimeoutOrOkWorker {
        always_timeout: bool,
        calls: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for TimeoutOrOkWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, tonic::Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "mock".into(),
                backend: "mock".into(),
                kernel_release: "test".into(),
                ready: true,
                max_slots: 2,
            }))
        }

        async fn execute_remote_step(
            &self,
            _req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, tonic::Status> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.always_timeout {
                Err(tonic::Status::deadline_exceeded(
                    "step 'deny' timed out after 120000ms",
                ))
            } else {
                Ok(Response::new(pb::ExecuteRemoteStepResponse {
                    exit_code: 0,
                    stdout: b"ok from peer".to_vec(),
                    stderr: Vec::new(),
                    duration_ms: 10,
                    vm_boot_ms: 0,
                    runner_backend: "mock_peer".into(),
                    worker_id: "w-peer".into(),
                    ..Default::default()
                }))
            }
        }
    }

    let spawn_mock_worker = |always_timeout: bool| async move {
        let calls = Arc::new(AtomicUsize::new(0));
        let svc = TimeoutOrOkWorker {
            always_timeout,
            calls: Arc::clone(&calls),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let _ = apply_grpc_server_defaults(tonic::transport::Server::builder())
                .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(svc))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await;
        });
        (ep, calls, handle)
    };

    // 2. Worker 1 times out, healthy Worker 2 succeeds on retry; Worker 1 transport failures stay 0.
    let (ep1, calls1, srv1) = spawn_mock_worker(true).await;
    let (ep2, calls2, srv2) = spawn_mock_worker(false).await;
    let srv_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    for (id, ep) in [("w-1", &ep1), ("w-2", &ep2)] {
        reg.register_worker(&pb::RegisterWorkerRequest {
            worker_id: id.into(),
            endpoint: ep.clone(),
            pool: "warm".into(),
            backend: "mock".into(),
            max_slots: 2,
            capacity_vcpus: 2,
            capacity_memory_mb: 1024,
            boot_nonce: id.into(),
        });
    }
    let mut step = mk_step("deny", vec!["true"]);
    step.stage = Stage::PrePr;
    step.resources.timeout_ms = 120_000;
    let runner = RemoteWorkerPoolRunner::new(reg.clone(), "warm", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_secs(2))
        .with_queue_timeout(Duration::from_secs(5));
    let out = runner
        .execute_step_with_context(
            ws_dir.path(),
            &step,
            &StepDispatchContext {
                repo_id: "org/repo-retry-ok".into(),
                ..Default::default()
            },
        )
        .await;
    // Wait: consistent hashing may pick either w-1 or w-2 first; find a repo_id that hits w-1 first.
    drop(out);
    let mut repo_hitting_w1 = None;
    for i in 0..64 {
        let candidate = format!("org/hit-w1-{i}");
        if let Some(lease) =
            reg.try_reserve_resources("warm", &candidate, StepResourceDemand::from_step(&step))
        {
            let wid = lease.worker_id.clone();
            drop(lease);
            if wid == "w-1" {
                repo_hitting_w1 = Some(candidate);
                break;
            }
        }
    }
    let repo_hitting_w1 = repo_hitting_w1.expect("expected repo hashing to w-1");
    calls1.store(0, Ordering::SeqCst);
    calls2.store(0, Ordering::SeqCst);
    let ok_out = runner
        .execute_step_with_context(
            ws_dir.path(),
            &step,
            &StepDispatchContext {
                repo_id: repo_hitting_w1.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ok_out.exit_code, 0);
    assert_eq!(ok_out.stdout, b"ok from peer");
    assert_eq!(calls1.load(Ordering::SeqCst), 1);
    assert_eq!(calls2.load(Ordering::SeqCst), 1);
    assert_eq!(
        reg.state
            .lock()
            .unwrap()
            .worker_generations
            .get("w-1")
            .unwrap()
            .consecutive_transport_failures,
        0
    );

    // 3. Three timeout workers with max_dispatch_attempts=3 stop at 2 total attempts (1 retry max).
    let (ep_a, calls_a, srv_a) = spawn_mock_worker(true).await;
    let (ep_b, calls_b, srv_b) = spawn_mock_worker(true).await;
    let (ep_c, calls_c, srv_c) = spawn_mock_worker(true).await;
    let srv_dir2 = tempfile::tempdir().unwrap();
    let cas2 = CasStore::open(srv_dir2.path()).await.unwrap();
    let reg2 = Arc::new(WorkerRegistry::new(cas2, 30_000));
    for (id, ep) in [("w-a", &ep_a), ("w-b", &ep_b), ("w-c", &ep_c)] {
        reg2.register_worker(&pb::RegisterWorkerRequest {
            worker_id: id.into(),
            endpoint: ep.clone(),
            pool: "warm".into(),
            backend: "mock".into(),
            max_slots: 2,
            capacity_vcpus: 2,
            capacity_memory_mb: 1024,
            boot_nonce: id.into(),
        });
    }
    let runner2 = RemoteWorkerPoolRunner::new(reg2.clone(), "warm", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_secs(2))
        .with_queue_timeout(Duration::from_secs(5));
    let err2 = runner2
        .execute_step_with_context(
            ws_dir.path(),
            &step,
            &StepDispatchContext {
                repo_id: "org/all-timeout".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(err2.to_string().contains("timed out after"));
    assert_eq!(
        calls_a.load(Ordering::SeqCst)
            + calls_b.load(Ordering::SeqCst)
            + calls_c.load(Ordering::SeqCst),
        2
    );

    // 4. Non-PrePr or >300s timeout never retries on peer.
    let mut big_step = step.clone();
    big_step.resources.timeout_ms = POOL_A_TIMEOUT_PEER_RETRY_MAX_STEP_TIMEOUT_MS + 1;
    calls_a.store(0, Ordering::SeqCst);
    calls_b.store(0, Ordering::SeqCst);
    calls_c.store(0, Ordering::SeqCst);
    let _ = runner2
        .execute_step_with_context(
            ws_dir.path(),
            &big_step,
            &StepDispatchContext {
                repo_id: "org/big-timeout".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        calls_a.load(Ordering::SeqCst)
            + calls_b.load(Ordering::SeqCst)
            + calls_c.load(Ordering::SeqCst),
        1
    );

    let mut post_step = step.clone();
    post_step.stage = Stage::PostMerge;
    calls_a.store(0, Ordering::SeqCst);
    calls_b.store(0, Ordering::SeqCst);
    calls_c.store(0, Ordering::SeqCst);
    let _ = runner2
        .execute_step_with_context(
            ws_dir.path(),
            &post_step,
            &StepDispatchContext {
                repo_id: "org/post-merge-timeout".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        calls_a.load(Ordering::SeqCst)
            + calls_b.load(Ordering::SeqCst)
            + calls_c.load(Ordering::SeqCst),
        1
    );

    for h in [srv1, srv2, srv_a, srv_b, srv_c] {
        h.abort();
    }
}

#[tokio::test]
async fn issue_245_propagates_run_id_and_repo_id_through_worker_service() {
    use std::sync::Mutex as StdMutex;
    type CapturedCtx = Option<(Option<String>, String)>;
    struct CaptureCtxRunner {
        seen: Arc<StdMutex<CapturedCtx>>,
    }
    #[async_trait]
    impl SandboxRunner for CaptureCtxRunner {
        fn backend_name(&self) -> &'static str {
            "capture_ctx"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            panic!("worker_service must always call execute_step_with_context")
        }
        async fn execute_step_with_context(
            &self,
            _ws: &Path,
            _step: &StepSpec,
            ctx: &StepDispatchContext,
        ) -> Result<StepExecutionOutput, RunnerError> {
            *self.seen.lock().unwrap() = Some((ctx.run_id.clone(), ctx.repo_id.clone()));
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "capture_ctx".into(),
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

    let seen = Arc::new(StdMutex::new(None));
    let tmp = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(tmp.path().join("l1")).unwrap());
    let node = Arc::new(WorkerNodeServiceImpl::new(
        "w-ctx".into(),
        Arc::new(CaptureCtxRunner { seen: seen.clone() }),
        l1,
        1,
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let srv = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(node))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    let ep = format!("http://{addr}");
    let cas_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(cas_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-ctx".into(),
        endpoint: ep,
        pool: "warm".into(),
        backend: "capture_ctx".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: "n-ctx".into(),
    });
    let runner = RemoteWorkerPoolRunner::new(registry, "warm", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_secs(2))
        .with_queue_timeout(Duration::from_secs(2));
    let ws = tempfile::tempdir().unwrap();
    let step = StepSpec {
        id: "ctx-step".into(),
        name: None,
        stage: sumex_core::Stage::PrePr,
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
        isolation: sumex_core::IsolationTier::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    runner
        .execute_step_with_context(
            ws.path(),
            &step,
            &StepDispatchContext {
                run_id: Some("run_01TESTCTX".into()),
                repo_id: "fike/ibitus-os".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        seen.lock().unwrap().clone(),
        Some((Some("run_01TESTCTX".into()), "fike/ibitus-os".into()))
    );
    srv.abort();
}

#[tokio::test]
async fn issue_254_remote_worker_propagates_timeout_partial_output_via_grpc() {
    let dir = tempfile::tempdir().unwrap();
    let ws = tempfile::tempdir().unwrap();
    std::fs::write(ws.path().join("README.md"), "ok\n").unwrap();

    let worker_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker_addr = worker_listener.local_addr().unwrap();
    let worker_endpoint = format!("http://{worker_addr}");

    let l1 = Arc::new(L1CasStore::open(dir.path().join("l1")).unwrap());
    let svc = WorkerNodeServiceImpl::new(
        "kata-254".to_string(),
        Arc::new(sumex_runner::LocalIsolatedRunner),
        l1,
        1,
    );
    let worker_srv = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(svc))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(
                worker_listener,
            ))
            .await
            .unwrap();
    });

    let mut client =
        pb::worker_node_service_client::WorkerNodeServiceClient::connect(worker_endpoint)
            .await
            .unwrap();
    let step = sumex_core::StepSpec {
        id: "deny".into(),
        name: None,
        stage: sumex_core::Stage::PrePr,
        command: vec![
            "sh".into(),
            "-c".into(),
            "printf 'remote-partial-out\\n'; printf 'remote-partial-err\\n' >&2; sleep 10".into(),
        ],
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
        resources: sumex_core::ResourceLimits {
            vcpus: 1,
            memory_mb: 256,
            timeout_ms: 400,
        },
        distiller: sumex_core::DistillerKind::Auto,
        isolation: sumex_core::IsolationTier::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    let req = pb::ExecuteRemoteStepRequest {
        run_id: "run-254".into(),
        workspace_token: "ws-254".into(),
        control_plane_endpoint: String::new(),
        files: vec![],
        step_spec_json: serde_json::to_string(&step).unwrap(),
        unified_diff: Vec::new(),
        has_unified_diff: false,
        repo_id: "acme/deny".into(),
        ..Default::default()
    };
    let status = client
        .execute_remote_step(req)
        .await
        .expect_err("remote step must time out");
    assert_eq!(status.code(), tonic::Code::DeadlineExceeded);
    let mapped = format_remote_step_rpc_error(
        "pool_b",
        "kata-254",
        "deny",
        400,
        Duration::from_secs(30),
        &status,
    );
    let msg = mapped.to_string();
    assert!(
        msg.starts_with(
            "remote runner error: pool_b worker 'kata-254': step 'deny' timed out after 400ms"
        ),
        "{msg}"
    );
    assert!(msg.contains("remote-partial-out"), "{msg}");
    assert!(msg.contains("remote-partial-err"), "{msg}");

    worker_srv.abort();
}

#[tokio::test]
async fn wave_b4_worker_l1_cache_hit_bypasses_fetch_lock_and_double_checks_under_lock() {
    use pb::worker_node_service_server::WorkerNodeService as _;
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(dir.path().join("l1")).unwrap());
    let payload = b"cached-content\n";
    let hex = hex::encode(Sha256::digest(payload));
    l1.put_verified(&hex, payload).unwrap();

    let worker_svc = Arc::new(WorkerNodeServiceImpl::new(
        "w-l1-fast".into(),
        Arc::new(LocalIsolatedRunner),
        l1.clone(),
        2,
    ));
    let step_json =
        serde_json::to_string(&super::tests::mk_test_step("cat-x", vec!["cat", "x.txt"])).unwrap();

    // 1. Hold fetch_lock: 100% L1 cache hit must still complete immediately.
    let hold = worker_svc.fetch_lock.lock().await;
    let hit_resp = tokio::time::timeout(
        Duration::from_millis(500),
        worker_svc.execute_remote_step(Request::new(pb::ExecuteRemoteStepRequest {
            run_id: "r1".into(),
            workspace_token: "t1".into(),
            control_plane_endpoint: String::new(),
            files: vec![pb::WorkspaceFileEntry {
                path: "x.txt".into(),
                sha256: hex.clone(),
                mode: 0o644,
                symlink_target: String::new(),
            }],
            step_spec_json: step_json.clone(),
            unified_diff: Vec::new(),
            has_unified_diff: false,
            repo_id: String::new(),
            ..Default::default()
        })),
    )
    .await
    .expect("L1 cache hit must bypass fetch_lock")
    .unwrap()
    .into_inner();
    assert_eq!(hit_resp.exit_code, 0);
    assert_eq!(hit_resp.l1_cache_hits, 1);
    assert_eq!(hit_resp.blobs_fetched, 0);

    // 2. Missing blob populated while waiting on fetch_lock must NOT call control plane.
    let payload2 = b"populated-under-lock\n";
    let hex2 = hex::encode(Sha256::digest(payload2));
    let ws_clone = worker_svc.clone();
    let req2 = pb::ExecuteRemoteStepRequest {
        run_id: "r2".into(),
        workspace_token: "t2".into(),
        control_plane_endpoint: String::new(),
        files: vec![pb::WorkspaceFileEntry {
            path: "x.txt".into(),
            sha256: hex2.clone(),
            mode: 0o644,
            symlink_target: String::new(),
        }],
        step_spec_json: step_json,
        unified_diff: Vec::new(),
        has_unified_diff: false,
        repo_id: String::new(),
        ..Default::default()
    };
    let task = tokio::spawn(async move { ws_clone.execute_remote_step(Request::new(req2)).await });
    tokio::time::sleep(Duration::from_millis(25)).await;
    l1.put_verified(&hex2, payload2).unwrap();
    drop(hold);

    let resp2 = tokio::time::timeout(Duration::from_millis(500), task)
        .await
        .expect("double-check under fetch_lock must complete promptly")
        .unwrap()
        .unwrap()
        .into_inner();
    assert_eq!(resp2.exit_code, 0);
    assert_eq!(resp2.l1_cache_hits, 1);
    assert_eq!(resp2.blobs_fetched, 0);
}

#[tokio::test]
async fn issue_273_grpc_propagates_cache_metrics_and_pool_b_forces_read_only() {
    use crate::engine::pb::worker_node_service_server::WorkerNodeService;
    use axum::http::StatusCode;
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::sync::Mutex as StdMutex;

    struct CaptureTrustSvc {
        seen_reqs: Arc<StdMutex<Vec<pb::ExecuteRemoteStepRequest>>>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for CaptureTrustSvc {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "w-273".into(),
                backend: "mock".into(),
                ready: true,
                kernel_release: String::new(),
                max_slots: 1,
            }))
        }
        async fn execute_remote_step(
            &self,
            req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            self.seen_reqs.lock().unwrap().push(req.into_inner());
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: Vec::new(),
                duration_ms: 4,
                vm_boot_ms: 0,
                runner_backend: "mock".into(),
                worker_id: "w-273".into(),
                output_files: Vec::new(),
                output_blobs: Vec::new(),
                l1_cache_hits: 0,
                blobs_fetched: 0,
                compile_cache_seed_outcome: "hit_overlay".into(),
                compile_cache_seed_ms: 11,
                compiler_cache_hits: 9,
                compiler_cache_misses: 3,
                seed_hydration_outcome: "published".into(),
                seed_hydration_ms: 42,
                mutant_cache_updates: Vec::new(),
            }))
        }
    }

    let seen = Arc::new(StdMutex::new(Vec::new()));
    let seen_srv = seen.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ep = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        let svc = pb::worker_node_service_server::WorkerNodeServiceServer::new(CaptureTrustSvc {
            seen_reqs: seen_srv,
        });
        let _ = tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await;
    });

    let ws = tempfile::tempdir().unwrap();
    let cas = CasStore::open(ws.path().join("cas")).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    reg.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-273".into(),
        endpoint: ep,
        pool: "warm".into(),
        backend: "mock".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: "b-273".into(),
    });

    let step = StepSpec {
        id: "build".into(),
        name: None,
        stage: Stage::PostMerge,
        command: vec!["true".into()],
        commands: vec![],
        workdir: ".".into(),
        depends_on: vec![],
        inputs: vec![],
        interface_inputs: vec![],
        outputs: vec![],
        env_allowlist: vec![],
        env: BTreeMap::new(),
        cache_policy: CachePolicy::ReadWrite,
        ast_early_cutoff: AstEarlyCutoffConfig::default(),
        flakiness: FlakinessConfig::default(),
        resources: ResourceLimits::default(),
        distiller: DistillerKind::Auto,
        isolation: IsolationTier::Auto,
        concurrency_group: None,
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    };
    let trusted_ctx = StepDispatchContext {
        run_id: Some("run-273-a".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "LOW".into(),
        allow_compiler_cache_write: true,
        hydrate_cargo_target_seed: true,
        ..Default::default()
    };

    // 1. Pool A (RemoteWorkerPoolRunner) forwards trust flags and returns cache/hydration metrics.
    let pool_a = RemoteWorkerPoolRunner::new(reg.clone(), "warm", "http://127.0.0.1:1")
        .with_no_worker_timeout(Duration::from_secs(2));
    let out_a = pool_a
        .execute_step_with_context(ws.path(), &step, &trusted_ctx)
        .await
        .unwrap();
    assert_eq!(out_a.compiler_cache_hits, 9);
    assert_eq!(out_a.compiler_cache_misses, 3);
    assert_eq!(out_a.seed_hydration_outcome.as_deref(), Some("published"));
    assert_eq!(out_a.seed_hydration_ms, 42);
    {
        let guard = seen.lock().unwrap();
        let first = guard.first().expect("first request recorded");
        assert_eq!(guard.len(), 1);
        assert_eq!(first.risk_level, "LOW");
        assert!(first.allow_compiler_cache_write);
        assert!(first.hydrate_cargo_target_seed);
    }

    // 2. Pool B (K8sSandboxPoolRunner) ALWAYS forces write/hydrate false on the wire even for trusted ctx.
    let k8s_app = axum::Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex/sandboxclaims",
            axum::routing::post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "metadata": { "name": "c-273" },
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "True" }],
                            "sandbox": { "name": "sb-273", "podIPs": ["127.0.0.1"] }
                        }
                    })),
                )
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex/sandboxclaims/{name}",
            axum::routing::get(|| async {
                Json(json!({
                    "metadata": { "name": "c-273" },
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": "sb-273", "podIPs": ["127.0.0.1"] }
                    }
                }))
            })
            .delete(|| async { StatusCode::OK }),
        );
    let k8s_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let k8s_url = format!("http://{}", k8s_listener.local_addr().unwrap());
    let k8s_srv = tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app).await;
    });
    let pool_b = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: k8s_url,
            namespace: "sumex".into(),
            warm_pool: "sumex-kata-pool".into(),
            bearer_token: String::new(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: port,
            control_plane_advertise_url: "http://127.0.0.1:1".into(),
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        reg,
    )
    .unwrap()
    .with_claim_queue_timeout(Duration::from_secs(5));
    let out_b = pool_b
        .execute_step_with_context(ws.path(), &step, &trusted_ctx)
        .await
        .unwrap();
    assert_eq!(out_b.compiler_cache_hits, 9);
    assert_eq!(out_b.compiler_cache_misses, 3);
    assert_eq!(out_b.seed_hydration_outcome.as_deref(), Some("published"));
    assert_eq!(out_b.seed_hydration_ms, 42);
    {
        let guard = seen.lock().unwrap();
        let second = guard.get(1).expect("second request recorded");
        assert_eq!(guard.len(), 2);
        assert_eq!(second.risk_level, "LOW");
        assert!(!second.allow_compiler_cache_write);
        assert!(!second.hydrate_cargo_target_seed);
    }

    // 3. WorkerNodeServiceImpl maps wire request trust flags into StepDispatchContext.
    struct CaptureCtxRunner {
        captured: Arc<StdMutex<Option<StepDispatchContext>>>,
    }
    #[async_trait]
    impl SandboxRunner for CaptureCtxRunner {
        fn backend_name(&self) -> &'static str {
            "capture_ctx_273"
        }
        async fn execute_step(
            &self,
            _ws: &Path,
            _step: &StepSpec,
        ) -> Result<StepExecutionOutput, sumex_runner::RunnerError> {
            unreachable!()
        }
        async fn execute_step_with_context(
            &self,
            _ws: &Path,
            _step: &StepSpec,
            ctx: &StepDispatchContext,
        ) -> Result<StepExecutionOutput, sumex_runner::RunnerError> {
            *self.captured.lock().unwrap() = Some(ctx.clone());
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "capture_ctx_273".into(),
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                compile_cache_seed_outcome: None,
                compile_cache_seed_ms: 0,
                compiler_cache_hits: 7,
                compiler_cache_misses: 2,
                seed_hydration_outcome: Some("skipped".into()),
                seed_hydration_ms: 5,
                mutant_cache_updates: Vec::new(),
            })
        }
    }
    let captured = Arc::new(StdMutex::new(None));
    let l1 = Arc::new(L1CasStore::open(ws.path().join("l1")).unwrap());
    let wsvc = WorkerNodeServiceImpl::new(
        "w-cap".into(),
        Arc::new(CaptureCtxRunner {
            captured: captured.clone(),
        }),
        l1,
        1,
    );
    let resp = wsvc
        .execute_remote_step(Request::new(pb::ExecuteRemoteStepRequest {
            run_id: "r-cap".into(),
            workspace_token: "ws-cap".into(),
            step_spec_json: serde_json::to_string(&step).unwrap(),
            repo_id: "fike/sumex".into(),
            risk_level: "HIGH".into(),
            allow_compiler_cache_write: true,
            hydrate_cargo_target_seed: true,
            mutant_cache_seed: Vec::new(),
            has_mutant_cache: false,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    let got_ctx = captured.lock().unwrap().clone().unwrap();
    assert_eq!(got_ctx.risk_level, "HIGH");
    assert!(got_ctx.allow_compiler_cache_write);
    assert!(got_ctx.hydrate_cargo_target_seed);
    assert_eq!(resp.compiler_cache_hits, 7);
    assert_eq!(resp.compiler_cache_misses, 2);
    assert_eq!(resp.seed_hydration_outcome, "skipped");
    assert_eq!(resp.seed_hydration_ms, 5);

    pool_b.drain_claim_cleanups(Duration::from_secs(5)).await;
    k8s_srv.abort();
    srv.abort();
}

#[tokio::test]
async fn issue_299_encode_mutant_cache_seed_and_worker_service_guards() {
    let mut step = mk_step("mut", vec!["true"]);
    let seed_bytes = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\tcaught\tpkg\tsrc/lib.rs\tmut\n".to_vec();
    let ctx = StepDispatchContext {
        mutant_cache_seed: Some(Arc::new(seed_bytes.clone())),
        allow_compiler_cache_write: true,
        ..Default::default()
    };

    // Not allowlisted (including non-empty allowlist without SUMEX_MUTANT_CACHE_SEED) -> empty/false.
    step.env_allowlist = vec!["CARGO_TARGET_DIR".into()];
    let (raw, has) = manifest::encode_mutant_cache_seed_for_rpc(&step, &ctx).unwrap();
    assert!(raw.is_empty());
    assert!(!has);

    // Allowlisted, missing seed -> empty/false.
    step.env_allowlist = vec![
        sumex_runner::STEP_MUTANT_CACHE_SEED_ENV_VAR.into(),
        sumex_runner::STEP_MUTANT_CACHE_OUT_ENV_VAR.into(),
    ];
    let (raw, has) =
        manifest::encode_mutant_cache_seed_for_rpc(&step, &StepDispatchContext::default()).unwrap();
    assert!(raw.is_empty());
    assert!(!has);

    // Oversized seed -> error.
    let huge_ctx = StepDispatchContext {
        mutant_cache_seed: Some(Arc::new(vec![
            b'x';
            sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES + 1
        ])),
        ..Default::default()
    };
    let err = manifest::encode_mutant_cache_seed_for_rpc(&step, &huge_ctx).unwrap_err();
    assert!(err.to_string().contains("exceeds"));

    // Exact boundary seed -> ok/true.
    let exact_ctx = StepDispatchContext {
        mutant_cache_seed: Some(Arc::new(vec![
            b'x';
            sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES
        ])),
        ..Default::default()
    };
    let (exact_raw, exact_has) =
        manifest::encode_mutant_cache_seed_for_rpc(&step, &exact_ctx).unwrap();
    assert!(exact_has);
    assert_eq!(exact_raw.len(), sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES);

    // Valid -> bytes/true.
    let (raw, has) = manifest::encode_mutant_cache_seed_for_rpc(&step, &ctx).unwrap();
    assert!(has);
    assert_eq!(raw, seed_bytes);

    // WorkerNodeService rejects oversized seed and respects allow_compiler_cache_write.
    use pb::worker_node_service_server::WorkerNodeService as _;
    let dir = tempfile::tempdir().unwrap();
    let l1 = Arc::new(L1CasStore::open(dir.path().join("l1")).unwrap());
    let worker_svc = WorkerNodeServiceImpl::new(
        "worker-299".into(),
        Arc::new(sumex_runner::LocalIsolatedRunner),
        l1,
        2,
    );

    let bad_req = pb::ExecuteRemoteStepRequest {
        run_id: "r1".into(),
        workspace_token: "ws".into(),
        control_plane_endpoint: "http://127.0.0.1:9".into(),
        files: vec![],
        step_spec_json: serde_json::to_string(&step).unwrap(),
        unified_diff: vec![],
        has_unified_diff: false,
        repo_id: "acme/repo".into(),
        risk_level: "LOW".into(),
        allow_compiler_cache_write: false,
        hydrate_cargo_target_seed: false,
        mutant_cache_seed: vec![b'z'; sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES + 1],
        has_mutant_cache: true,
        ephemeral_release_env: Default::default(),
    };
    let status = worker_svc
        .execute_remote_step(Request::new(bad_req))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);

    let mut ok_exact_step = mk_step("mut", vec!["true"]);
    ok_exact_step.env_allowlist = vec![sumex_runner::STEP_MUTANT_CACHE_SEED_ENV_VAR.into()];
    let ok_exact_resp = worker_svc
        .execute_remote_step(Request::new(pb::ExecuteRemoteStepRequest {
            run_id: "r1-exact".into(),
            workspace_token: "ws".into(),
            control_plane_endpoint: "http://127.0.0.1:9".into(),
            files: vec![],
            step_spec_json: serde_json::to_string(&ok_exact_step).unwrap(),
            unified_diff: vec![],
            has_unified_diff: false,
            repo_id: "acme/repo".into(),
            risk_level: "LOW".into(),
            allow_compiler_cache_write: false,
            hydrate_cargo_target_seed: false,
            mutant_cache_seed: vec![b'z'; sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES],
            has_mutant_cache: true,
            ephemeral_release_env: Default::default(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ok_exact_resp.exit_code, 0);

    let write_line = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\tcaught\tpkg\tsrc/lib.rs\tmut2\n";
    let mut emit_step = mk_step(
        "mut",
        vec![
            "sh",
            "-c",
            "cat \"$SUMEX_MUTANT_CACHE_SEED\"; if [ -n \"${SUMEX_MUTANT_CACHE_OUT:-}\" ]; then printf '%s' \"$1\" > \"$SUMEX_MUTANT_CACHE_OUT\"; fi",
            "sh",
            write_line,
        ],
    );
    emit_step.env_allowlist = vec![
        sumex_runner::STEP_MUTANT_CACHE_SEED_ENV_VAR.into(),
        sumex_runner::STEP_MUTANT_CACHE_OUT_ENV_VAR.into(),
    ];
    let step_json = serde_json::to_string(&emit_step).unwrap();

    let ro_resp = worker_svc
        .execute_remote_step(Request::new(pb::ExecuteRemoteStepRequest {
            run_id: "r2".into(),
            workspace_token: "ws".into(),
            control_plane_endpoint: "http://127.0.0.1:9".into(),
            files: vec![],
            step_spec_json: step_json.clone(),
            unified_diff: vec![],
            has_unified_diff: false,
            repo_id: "acme/repo".into(),
            risk_level: "LOW".into(),
            allow_compiler_cache_write: false,
            hydrate_cargo_target_seed: false,
            mutant_cache_seed: seed_bytes.clone(),
            has_mutant_cache: true,
            ephemeral_release_env: Default::default(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ro_resp.exit_code, 0);
    assert!(ro_resp.mutant_cache_updates.is_empty());

    let rw_resp = worker_svc
        .execute_remote_step(Request::new(pb::ExecuteRemoteStepRequest {
            run_id: "r3".into(),
            workspace_token: "ws".into(),
            control_plane_endpoint: "http://127.0.0.1:9".into(),
            files: vec![],
            step_spec_json: step_json,
            unified_diff: vec![],
            has_unified_diff: false,
            repo_id: "acme/repo".into(),
            risk_level: "LOW".into(),
            allow_compiler_cache_write: true,
            hydrate_cargo_target_seed: false,
            mutant_cache_seed: seed_bytes,
            has_mutant_cache: true,
            ephemeral_release_env: Default::default(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rw_resp.exit_code, 0);
    assert!(String::from_utf8_lossy(&rw_resp.stdout).contains("aaaaaaaaaaaaaaaa"));
    assert_eq!(rw_resp.mutant_cache_updates, write_line.as_bytes());
}
