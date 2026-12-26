// SPDX-License-Identifier: Apache-2.0

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use sumex_core::CasStore;
use sumex_core::dag::{
    AstEarlyCutoffConfig, CachePolicy, DistillerKind, FlakinessConfig, IsolationTier,
    ResourceLimits, Stage, StepSpec,
};
use sumex_core::merge_queue::{QueueItemStatus, QueuedPatch, SpeculativeMergeQueue};
use sumex_policy::{AuditActor, AuditLog, AuditRecord};
use sumex_runner::{LocalIsolatedRunner, SandboxRunner};
use sumex_server::cluster::{
    K8sSandboxConfig, K8sSandboxPoolRunner, RemoteWorkerPoolRunner, StepResourceDemand,
    WorkerRegistry,
};
use sumex_server::engine::pb;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};

fn basic_step(id: &str, cmd: Vec<String>, timeout_ms: u64) -> StepSpec {
    StepSpec {
        id: id.to_string(),
        name: None,
        stage: Stage::PrePr,
        command: cmd,
        commands: vec![],
        workdir: ".".to_string(),
        depends_on: vec![],
        inputs: vec!["**/*".to_string()],
        interface_inputs: vec![],
        outputs: vec![],
        env_allowlist: vec![],
        env: BTreeMap::new(),
        cache_policy: CachePolicy::Disabled,
        ast_early_cutoff: AstEarlyCutoffConfig::default(),
        flakiness: FlakinessConfig::default(),
        resources: ResourceLimits {
            vcpus: 1,
            memory_mb: 256,
            timeout_ms,
        },
        distiller: DistillerKind::Auto,
        isolation: IsolationTier::Auto,
        concurrency_group: None,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    }
}

#[derive(Clone)]
struct MockK8sState {
    created: Arc<Notify>,
    deleted: Arc<Notify>,
    delete_count: Arc<AtomicUsize>,
    token_file: Option<std::path::PathBuf>,
    v1_401_seen: Arc<AtomicUsize>,
    v2_seen: Arc<AtomicUsize>,
    deleted_with_v2: Arc<AtomicBool>,
}

#[tokio::test]
async fn k8s_sandbox_claim_cancelled_mid_wait_deletes_claim() {
    let st = MockK8sState {
        created: Arc::new(Notify::new()),
        deleted: Arc::new(Notify::new()),
        delete_count: Arc::new(AtomicUsize::new(0)),
        token_file: None,
        v1_401_seen: Arc::new(AtomicUsize::new(0)),
        v2_seen: Arc::new(AtomicUsize::new(0)),
        deleted_with_v2: Arc::new(AtomicBool::new(false)),
    };

    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims",
            post(
                |State(s): State<MockK8sState>, Json(v): Json<Value>| async move {
                    s.created.notify_waiters();
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "metadata": { "name": v["metadata"]["name"] },
                            "status": { "conditions": [{ "type": "Ready", "status": "False" }] }
                        })),
                    )
                },
            ),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims/{name}",
            get(|Path(name): Path<String>| async move {
                Json(json!({
                    "metadata": { "name": name },
                    "status": { "conditions": [{ "type": "Ready", "status": "False" }] }
                }))
            })
            .delete(|State(s): State<MockK8sState>| async move {
                s.delete_count.fetch_add(1, Ordering::SeqCst);
                s.deleted.notify_waiters();
                (StatusCode::OK, Json(json!({ "status": "Success" })))
            }),
        )
        .with_state(st.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("cas"))
        .await
        .expect("open cas");
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let runner = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{addr}"),
                namespace: "sumex-system".into(),
                warm_pool: "sumex-kata-pool".into(),
                bearer_token: "static_k8s_tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(30),
                worker_auth_token: None,
            },
            registry,
        )
        .expect("k8s runner"),
    );

    let ws_dir = dir.path().join("ws");
    std::fs::create_dir_all(&ws_dir).expect("create ws");
    let step = basic_step("cancel-claim", vec!["echo".into(), "ok".into()], 5_000);

    let created_wait = st.created.notified();
    tokio::pin!(created_wait);
    created_wait.as_mut().enable();
    let deleted_wait = st.deleted.notified();
    tokio::pin!(deleted_wait);
    deleted_wait.as_mut().enable();
    let handle = tokio::spawn({
        let runner = Arc::clone(&runner);
        let ws = ws_dir.clone();
        async move { runner.execute_step(&ws, &step).await }
    });

    tokio::time::timeout(Duration::from_secs(3), created_wait)
        .await
        .expect("claim created");
    handle.abort();
    let _ = handle.await;

    tokio::time::timeout(Duration::from_secs(3), deleted_wait)
        .await
        .expect("SandboxClaim must be deleted on mid-wait cancellation");
    assert!(st.delete_count.load(Ordering::SeqCst) >= 1);
}

#[cfg(unix)]
#[tokio::test]
async fn local_runner_cancelled_mid_step_kills_process_group() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path();
    let pid_file = ws.join("child.pid");
    let step = basic_step(
        "sleep-cancel",
        vec![
            "sh".into(),
            "-c".into(),
            "echo $$ > child.pid && exec sleep 30".into(),
        ],
        30_000,
    );

    let runner = LocalIsolatedRunner;
    let pid = {
        let mut fut = runner.execute_step(ws, &step);
        let mut child_pid: Option<u32> = None;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            tokio::select! {
                _ = &mut fut => panic!("sleep step should not finish before cancellation"),
                _ = tokio::time::sleep(Duration::from_millis(25)) => {
                    if let Ok(raw) = std::fs::read_to_string(&pid_file)
                        && let Ok(pid) = raw.trim().parse::<u32>()
                    {
                        child_pid = Some(pid);
                        break;
                    }
                }
            }
        }
        child_pid.expect("child pid should have been written before cancel")
    };

    let proc_stat = std::path::PathBuf::from(format!("/proc/{pid}/stat"));
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match std::fs::read_to_string(&proc_stat) {
            Err(_) => break,
            Ok(stat_line) if stat_line.contains(") Z ") => break,
            Ok(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok(stat_line) => {
                panic!("child pid {pid} still alive after drop: {stat_line}");
            }
        }
    }
}

#[tokio::test]
async fn fifo_worker_queue_cancellation_unblocks_next_waiter() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("cas"))
        .await
        .expect("open cas");
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "w-fifo".into(),
        endpoint: "http://127.0.0.1:50052".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 1,
        capacity_vcpus: 4,
        capacity_memory_mb: 2048,
        boot_nonce: String::new(),
    });

    let lease_holder = registry
        .acquire_worker_slot("warm", "org/repo", Duration::from_secs(2))
        .await
        .expect("acquire initial slot");

    let wait_for_queued = |expected: u64| {
        let reg = Arc::clone(&registry);
        async move {
            let deadline = Instant::now() + Duration::from_secs(2);
            while reg.snapshot().queued_steps < expected {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for queued_steps >= {expected} (got {})",
                    reg.snapshot().queued_steps
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };

    let reg_a = Arc::clone(&registry);
    let handle_a = tokio::spawn(async move {
        reg_a
            .acquire_worker_resources_queued_bounded(
                "warm",
                "org/repo",
                StepResourceDemand::default(),
                Duration::from_secs(5),
                Some(Duration::from_secs(5)),
            )
            .await
    });
    wait_for_queued(1).await;

    let reg_b = Arc::clone(&registry);
    let handle_b = tokio::spawn(async move {
        reg_b
            .acquire_worker_resources_queued_bounded(
                "warm",
                "org/repo",
                StepResourceDemand::default(),
                Duration::from_secs(5),
                Some(Duration::from_secs(5)),
            )
            .await
    });
    wait_for_queued(2).await;

    // Cancel queued waiter A while holder still occupies slot 0
    handle_a.abort();
    let _ = handle_a.await;
    drop(lease_holder);

    let lease_b = tokio::time::timeout(Duration::from_secs(2), handle_b)
        .await
        .expect("waiter B should wake promptly after waiter A cancel")
        .expect("join waiter B")
        .expect("waiter B acquire slot");
    assert_eq!(registry.snapshot().in_flight_slots, 1);

    drop(lease_b);
    assert_eq!(registry.snapshot().in_flight_slots, 0);
}

#[tokio::test]
async fn speculative_merge_queue_concurrent_cancel_no_poison() {
    let mq = Arc::new(Mutex::new(SpeculativeMergeQueue::new()));

    // Task A acquires mutex then cancels inside tokio::select! before mutating
    let mq_a = Arc::clone(&mq);
    let enqueued = Arc::new(Notify::new());
    let enqueued_sig = Arc::clone(&enqueued);
    let hold_fut = async move {
        let mut guard = mq_a.lock().await;
        assert!(guard.enqueue(QueuedPatch {
            patch_id: "P1".into(),
            repo_id: "org/repo".into(),
            base_commit: "base1".into(),
            touched_paths: vec!["src/a.rs".into()],
            unified_diff: String::new(),
            extra_files: vec![],
            status: QueueItemStatus::Pending,
        }));
        enqueued_sig.notify_one();
        tokio::time::sleep(Duration::from_secs(10)).await;
    };
    tokio::select! {
        _ = hold_fut => {}
        _ = enqueued.notified() => {}
    }

    let mut guard = mq.lock().await;
    assert!(guard.enqueue(QueuedPatch {
        patch_id: "P2".into(),
        repo_id: "org/repo".into(),
        base_commit: "base1".into(),
        touched_paths: vec!["src/b.rs".into()],
        unified_diff: String::new(),
        extra_files: vec![],
        status: QueueItemStatus::Pending,
    }));
    let batches = guard.plan_speculative_batches(4);
    assert_eq!(batches.len(), 2);
    guard.report_outcome("P1", true);
    let (active, merged, rejected) = guard.snapshot();
    assert_eq!(active.len(), 1);
    assert_eq!(merged, vec!["P1".to_string()]);
    assert!(rejected.is_empty());
}

#[tokio::test]
async fn k8s_token_file_rotation_recovers_from_401() {
    let dir = tempfile::tempdir().expect("tempdir");
    let token_path = dir.path().join("sa.token");
    std::fs::write(&token_path, "tok_v1\n").expect("write v1 token");

    let st = MockK8sState {
        created: Arc::new(Notify::new()),
        deleted: Arc::new(Notify::new()),
        delete_count: Arc::new(AtomicUsize::new(0)),
        token_file: Some(token_path.clone()),
        v1_401_seen: Arc::new(AtomicUsize::new(0)),
        v2_seen: Arc::new(AtomicUsize::new(0)),
        deleted_with_v2: Arc::new(AtomicBool::new(false)),
    };

    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims",
            post(
                |State(s): State<MockK8sState>, headers: HeaderMap, Json(v): Json<Value>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|val| val.to_str().ok())
                        .unwrap_or("");
                    if auth == "Bearer tok_v1" {
                        s.v1_401_seen.fetch_add(1, Ordering::SeqCst);
                        if let Some(ref p) = s.token_file {
                            let _ = std::fs::write(p, "tok_v2\n");
                        }
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "reason": "Expired" })));
                    }
                    if auth == "Bearer tok_v2" {
                        s.v2_seen.fetch_add(1, Ordering::SeqCst);
                        return (
                            StatusCode::CREATED,
                            Json(json!({ "metadata": { "name": v["metadata"]["name"] } })),
                        );
                    }
                    (StatusCode::UNAUTHORIZED, Json(json!({ "reason": "Bad" })))
                },
            ),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims/{name}",
            get(|Path(name): Path<String>| async move {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "message": format!("not found {name}") })),
                )
            })
            .delete(|State(s): State<MockK8sState>, headers: HeaderMap| async move {
                if headers
                    .get("authorization")
                    .and_then(|val| val.to_str().ok())
                    == Some("Bearer tok_v2")
                {
                    s.deleted_with_v2.store(true, Ordering::SeqCst);
                }
                s.delete_count.fetch_add(1, Ordering::SeqCst);
                (StatusCode::OK, Json(json!({ "status": "Success" })))
            }),
        )
        .with_state(st.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cas = CasStore::open(dir.path().join("cas"))
        .await
        .expect("open cas");
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{addr}"),
            namespace: "sumex-system".into(),
            warm_pool: "sumex-kata-pool".into(),
            bearer_token: String::new(),
            token_file: Some(token_path),
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(2),
            worker_auth_token: None,
        },
        registry,
    )
    .expect("k8s runner")
    .with_token_refresh_ttl(Duration::from_secs(60));

    let ws_dir = dir.path().join("ws");
    std::fs::create_dir_all(&ws_dir).expect("create ws");
    let step = basic_step("rot-test", vec!["echo".into(), "ok".into()], 2_000);
    let err = runner
        .execute_step(&ws_dir, &step)
        .await
        .expect_err("mock GET 404 aborts after claim create");
    assert!(
        err.to_string().contains("404"),
        "expected runner to advance past 401 token rotation to GET 404, got: {err}"
    );
    assert!(st.v1_401_seen.load(Ordering::SeqCst) >= 1);
    assert!(st.v2_seen.load(Ordering::SeqCst) >= 1);
    assert!(st.deleted_with_v2.load(Ordering::SeqCst));
}

#[test]
fn audit_log_fail_closed_on_truncated_non_utf8_and_tampered_lines() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    let mut audit = AuditLog::open(&path).expect("open audit");
    let actor = AuditActor {
        kind: "AGENT".into(),
        identity: "bot-1".into(),
        model_name: None,
        model_version: None,
        session_id: None,
        origin_ref: None,
    };
    audit
        .append(AuditRecord {
            timestamp_unix_ms: 1_700_000_000_000,
            actor: actor.clone(),
            run_id: "run_1".into(),
            repo_id: "org/repo".into(),
            base_commit: "base1".into(),
            virtual_tree_hash: "tree1".into(),
            run_state: "PASSED".into(),
            policy_decision: "Allow".into(),
            risk_level: "Low".into(),
            provenance_cas_hash: "sha256:slsa1".into(),
        })
        .expect("append 1");
    audit
        .append(AuditRecord {
            timestamp_unix_ms: 1_700_000_001_000,
            actor,
            run_id: "run_2".into(),
            repo_id: "org/repo".into(),
            base_commit: "base2".into(),
            virtual_tree_hash: "tree2".into(),
            run_state: "PASSED".into(),
            policy_decision: "Allow".into(),
            risk_level: "Low".into(),
            provenance_cas_hash: "sha256:slsa2".into(),
        })
        .expect("append 2");
    assert_eq!(AuditLog::verify_chain_at(&path).expect("valid"), (true, 2));

    let orig = std::fs::read(&path).expect("read audit");

    // 1. Tampered middle byte
    let tampered_path = dir.path().join("audit_tampered.jsonl");
    let tampered_str = String::from_utf8(orig.clone())
        .expect("utf8")
        .replacen("run_1", "run_X", 1);
    std::fs::write(&tampered_path, tampered_str).expect("write tampered");
    assert!(
        !matches!(AuditLog::verify_chain_at(&tampered_path), Ok((true, _))),
        "tampered audit chain must fail closed"
    );

    // 2. Crash-truncated tail line
    let trunc_path = dir.path().join("audit_trunc.jsonl");
    let mut trunc_bytes = orig.clone();
    let keep = trunc_bytes.len().saturating_sub(15);
    trunc_bytes.truncate(keep);
    std::fs::write(&trunc_path, &trunc_bytes).expect("write truncated");
    assert!(
        !matches!(AuditLog::verify_chain_at(&trunc_path), Ok((true, _))),
        "truncated audit log must fail closed"
    );

    // 3. Invalid non-UTF-8 trailing bytes
    let non_utf8_path = dir.path().join("audit_non_utf8.jsonl");
    let mut non_utf8_bytes = orig;
    non_utf8_bytes.extend_from_slice(b"\xff\xfe\xfd\n");
    std::fs::write(&non_utf8_path, &non_utf8_bytes).expect("write non-utf8");
    assert!(
        !matches!(AuditLog::verify_chain_at(&non_utf8_path), Ok((true, _))),
        "non-UTF-8 audit log must fail closed"
    );
}

#[tokio::test]
async fn cas_put_blob_heals_corrupted_partial_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path()).await.expect("open cas");
    let payload = b"healed-cas-payload-v1";
    let digest = cas.put_blob(payload).await.expect("initial put_blob");
    let hex_part = digest.strip_prefix("sha256:").expect("sha256 prefix");
    let shard: String = hex_part.chars().take(2).collect();
    let blob_path = dir.path().join("cas/objects").join(shard).join(hex_part);

    // Truncate/corrupt on-disk object file
    std::fs::write(&blob_path, b"corrupt").expect("corrupt blob file");
    assert!(
        cas.get_blob(&digest).await.is_err(),
        "reading corrupted blob must error on hash verification"
    );

    // Re-putting identical payload must detect mismatch and atomically heal the object
    let healed_digest = cas.put_blob(payload).await.expect("healing put_blob");
    assert_eq!(healed_digest, digest);
    let read_back = cas.get_blob(&digest).await.expect("read back healed blob");
    assert_eq!(read_back, payload);
}

#[tokio::test]
async fn remote_worker_rpc_stall_times_out_and_releases_slot() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    // Accept incoming TCP connections and hold sockets open forever without HTTP/2 preface response
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            held.push(sock);
        }
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("cas"))
        .await
        .expect("open cas");
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    registry.register_worker(&pb::RegisterWorkerRequest {
        worker_id: "stalled-worker".into(),
        endpoint: format!("http://{addr}"),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 1,
        capacity_vcpus: 2,
        capacity_memory_mb: 1024,
        boot_nonce: String::new(),
    });

    let mut runner =
        RemoteWorkerPoolRunner::new(Arc::clone(&registry), "warm", "http://127.0.0.1:50051")
            .with_no_worker_timeout(Duration::from_millis(500))
            .with_queue_timeout(Duration::from_millis(500));
    runner.max_dispatch_attempts = 1;
    runner.rpc_timeout_overhead = Duration::from_millis(200);

    let ws_dir = dir.path().join("ws");
    std::fs::create_dir_all(&ws_dir).expect("create ws");
    let step = basic_step("rpc-stall", vec!["echo".into(), "ok".into()], 200);

    let t0 = Instant::now();
    let res = runner.execute_step(&ws_dir, &step).await;
    assert!(res.is_err(), "stalled RPC must time out cleanly");
    assert!(
        t0.elapsed() < Duration::from_secs(6),
        "stalled RPC took too long: {:?}",
        t0.elapsed()
    );
    assert_eq!(
        registry.snapshot().in_flight_slots,
        0,
        "slot lease must be released after stalled RPC timeout"
    );
}

#[test]
fn issue_165_red_fixed_histogram_snapshot_is_monotonic_and_preserves_sum_under_contention() {
    use sumex_server::metrics::FixedHistogram;

    static BOUNDS: &[f64] = &[1.0, 5.0, 10.0, 50.0, 100.0];
    let hist = Arc::new(FixedHistogram::new(BOUNDS));
    let done = Arc::new(AtomicBool::new(false));

    let threads = 8usize;
    let iters = 2_000usize;
    let mut handles = Vec::new();
    for t in 0..threads {
        let h = Arc::clone(&hist);
        handles.push(std::thread::spawn(move || {
            for i in 0..iters {
                let v = match (t + i) % 5 {
                    0 => 0.5,
                    1 => 3.0,
                    2 => 7.5,
                    3 => 25.0,
                    _ => 75.0,
                };
                h.observe(v);
            }
        }));
    }

    let reader_h = Arc::clone(&hist);
    let reader_done = Arc::clone(&done);
    let reader = std::thread::spawn(move || {
        let mut prev_total = 0u64;
        while !reader_done.load(Ordering::Acquire) {
            let (buckets, total, _sum) = reader_h.snapshot();
            assert!(
                total >= prev_total,
                "total decreased: {total} < {prev_total}"
            );
            prev_total = total;
            let mut prev_b = 0u64;
            for (_, cnt) in &buckets {
                assert!(*cnt >= prev_b, "buckets non-monotonic: {buckets:?}");
                prev_b = *cnt;
            }
            assert!(
                prev_b <= total,
                "cumulative bucket {prev_b} exceeded total {total}!"
            );
        }
    });

    for h in handles {
        h.join().unwrap();
    }
    done.store(true, Ordering::Release);
    reader.join().unwrap();

    let (buckets, total, sum) = hist.snapshot();
    let expected_total = (threads * iters) as u64;
    assert_eq!(total, expected_total);
    assert_eq!(buckets.last().unwrap().1, expected_total);
    let expected_sum: f64 = (0..threads)
        .flat_map(|t| {
            (0..iters).map(move |i| match (t + i) % 5 {
                0 => 0.5,
                1 => 3.0,
                2 => 7.5,
                3 => 25.0,
                _ => 75.0,
            })
        })
        .sum();
    assert!(
        (sum - expected_sum).abs() < 1e-6,
        "concurrent observe() dropped sum updates: got {sum}, expected {expected_sum}"
    );
}

#[tokio::test]
async fn issue_217_k8s_max_concurrent_claims_throttles_without_expiring_claim_timeout() {
    use sumex_server::cluster::{L1CasStore, WorkerNodeServiceImpl, WorkerRegistryGrpcService};

    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("cas"))
        .await
        .expect("open cas");
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let reg_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind reg");
    let reg_addr = reg_listener.local_addr().expect("reg addr");
    let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
        WorkerRegistryGrpcService::new(registry.clone()),
    );
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
        let _ = tonic::transport::Server::builder()
            .add_service(reg_svc)
            .serve_with_incoming(incoming)
            .await;
    });

    let l1 = Arc::new(L1CasStore::open(dir.path().join("l1")).expect("l1 cas"));
    let worker_svc = Arc::new(WorkerNodeServiceImpl::new(
        "kata-pod-1".into(),
        Arc::new(LocalIsolatedRunner),
        l1,
        4,
    ));
    let worker_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind worker");
    let worker_port = worker_listener.local_addr().expect("worker addr").port();
    let worker_srv = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(worker_svc);
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(worker_listener);
        let _ = tonic::transport::Server::builder()
            .add_service(worker_srv)
            .serve_with_incoming(incoming)
            .await;
    });

    #[derive(Clone, Default)]
    struct ThrottleMockState {
        active_claims: Arc<AtomicUsize>,
        max_active_claims: Arc<AtomicUsize>,
        total_created: Arc<AtomicUsize>,
        total_deleted: Arc<AtomicUsize>,
    }

    let st = ThrottleMockState::default();
    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims",
            post(|State(s): State<ThrottleMockState>| async move {
                let active = s.active_claims.fetch_add(1, Ordering::SeqCst) + 1;
                s.max_active_claims.fetch_max(active, Ordering::SeqCst);
                s.total_created.fetch_add(1, Ordering::SeqCst);
                (StatusCode::CREATED, Json(json!({})))
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims/{name}",
            get(|| async move {
                (
                    StatusCode::OK,
                    Json(json!({
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "True" }],
                            "sandbox": { "name": "kata-pod-1", "podIPs": ["127.0.0.1"] }
                        }
                    })),
                )
            })
            .delete(|State(s): State<ThrottleMockState>| async move {
                // Keep claim "alive" across DELETE latency to prove permit is held through cleanup.
                tokio::time::sleep(Duration::from_millis(250)).await;
                s.active_claims.fetch_sub(1, Ordering::SeqCst);
                s.total_deleted.fetch_add(1, Ordering::SeqCst);
                (StatusCode::OK, Json(json!({ "status": "Success" })))
            }),
        )
        .with_state(st.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind k8s");
    let k8s_addr = listener.local_addr().expect("k8s addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let runner = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "sumex-system".into(),
                warm_pool: "sumex-kata-pool".into(),
                bearer_token: "throttle_tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port,
                control_plane_advertise_url: format!("http://{reg_addr}"),
                // Shorter than 3 waves of 250ms DELETE cleanup (750ms total), so queued steps
                // would time out if claim_timeout started before permit acquisition.
                claim_timeout: Duration::from_millis(600),
                worker_auth_token: None,
            },
            registry,
        )
        .expect("k8s runner")
        .with_max_concurrent_claims(2),
    );

    let ws_dir = dir.path().join("ws");
    std::fs::create_dir_all(&ws_dir).expect("create ws");
    let start = Instant::now();
    let mut handles = Vec::new();
    for i in 0..5 {
        let runner = Arc::clone(&runner);
        let ws = ws_dir.clone();
        let step = basic_step(
            &format!("throttle-{i}"),
            vec!["echo".into(), "ok".into()],
            5_000,
        );
        handles.push(tokio::spawn(async move {
            runner.execute_step(&ws, &step).await
        }));
    }

    for (i, h) in handles.into_iter().enumerate() {
        let out = h
            .await
            .expect("task join")
            .unwrap_or_else(|e| panic!("task {i} failed: {e}"));
        assert_eq!(out.exit_code, 0, "task {i} unexpected exit code");
    }

    let elapsed = start.elapsed();
    assert_eq!(
        st.max_active_claims.load(Ordering::SeqCst),
        2,
        "at most 2 SandboxClaims must be active concurrently (including DELETE cleanup)"
    );
    assert_eq!(st.total_created.load(Ordering::SeqCst), 5);
    assert_eq!(st.total_deleted.load(Ordering::SeqCst), 5);
    assert_eq!(st.active_claims.load(Ordering::SeqCst), 0);
    assert!(
        elapsed >= Duration::from_millis(450),
        "expected >= 3 wave serialization latency (got {elapsed:?})"
    );
}

#[tokio::test]
async fn issue_217_k8s_cancelled_waiters_and_shutdown_do_not_leak_permits_or_claims() {
    use sumex_server::cluster::{L1CasStore, WorkerNodeServiceImpl, WorkerRegistryGrpcService};

    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("cas"))
        .await
        .expect("open cas");
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let reg_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind reg");
    let reg_addr = reg_listener.local_addr().expect("reg addr");
    let reg_svc = pb::worker_registry_service_server::WorkerRegistryServiceServer::new(
        WorkerRegistryGrpcService::new(registry.clone()),
    );
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(reg_listener);
        let _ = tonic::transport::Server::builder()
            .add_service(reg_svc)
            .serve_with_incoming(incoming)
            .await;
    });

    let l1 = Arc::new(L1CasStore::open(dir.path().join("l1")).expect("l1 cas"));
    let worker_svc = Arc::new(WorkerNodeServiceImpl::new(
        "kata-pod-1".into(),
        Arc::new(LocalIsolatedRunner),
        l1,
        2,
    ));
    let worker_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind worker");
    let worker_port = worker_listener.local_addr().expect("worker addr").port();
    let worker_srv = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(worker_svc);
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(worker_listener);
        let _ = tonic::transport::Server::builder()
            .add_service(worker_srv)
            .serve_with_incoming(incoming)
            .await;
    });

    #[derive(Clone)]
    struct CancelMockState {
        created: Arc<Notify>,
        deleted: Arc<Notify>,
        total_created: Arc<AtomicUsize>,
        total_deleted: Arc<AtomicUsize>,
        ready: Arc<AtomicBool>,
        worker_ip: String,
    }

    let st = CancelMockState {
        created: Arc::new(Notify::new()),
        deleted: Arc::new(Notify::new()),
        total_created: Arc::new(AtomicUsize::new(0)),
        total_deleted: Arc::new(AtomicUsize::new(0)),
        ready: Arc::new(AtomicBool::new(false)),
        worker_ip: "127.0.0.1".into(),
    };

    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims",
            post(|State(s): State<CancelMockState>| async move {
                s.total_created.fetch_add(1, Ordering::SeqCst);
                s.created.notify_waiters();
                (StatusCode::CREATED, Json(json!({})))
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims/{name}",
            get(|State(s): State<CancelMockState>| async move {
                if s.ready.load(Ordering::SeqCst) {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "status": {
                                "conditions": [{ "type": "Ready", "status": "True" }],
                                "sandbox": { "name": "kata-pod-1", "podIPs": [s.worker_ip] }
                            }
                        })),
                    )
                } else {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "status": { "conditions": [{ "type": "Ready", "status": "False" }] }
                        })),
                    )
                }
            })
            .delete(|State(s): State<CancelMockState>| async move {
                s.total_deleted.fetch_add(1, Ordering::SeqCst);
                s.deleted.notify_waiters();
                (StatusCode::OK, Json(json!({ "status": "Success" })))
            }),
        )
        .with_state(st.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind k8s");
    let k8s_addr = listener.local_addr().expect("k8s addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ws_dir = dir.path().join("ws");
    std::fs::create_dir_all(&ws_dir).expect("create ws");
    let step = basic_step("cancel-waiter", vec!["echo".into(), "ok".into()], 5_000);

    // Sub-case A: task cancellation while queued and while active must not leak permits or claims.
    let runner_a = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "sumex-system".into(),
                warm_pool: "sumex-kata-pool".into(),
                bearer_token: "cancel_tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port,
                control_plane_advertise_url: format!("http://{reg_addr}"),
                claim_timeout: Duration::from_secs(5),
                worker_auth_token: None,
            },
            registry.clone(),
        )
        .expect("runner_a")
        .with_max_concurrent_claims(1),
    );

    let created_1 = st.created.notified();
    tokio::pin!(created_1);
    created_1.as_mut().enable();
    let deleted_1 = st.deleted.notified();
    tokio::pin!(deleted_1);
    deleted_1.as_mut().enable();
    let h1 = tokio::spawn({
        let r = Arc::clone(&runner_a);
        let ws = ws_dir.clone();
        let s = step.clone();
        async move { r.execute_step(&ws, &s).await }
    });
    tokio::time::timeout(Duration::from_secs(2), created_1)
        .await
        .expect("claim 1 created");

    let h2 = tokio::spawn({
        let r = Arc::clone(&runner_a);
        let ws = ws_dir.clone();
        let s = step.clone();
        async move { r.execute_step(&ws, &s).await }
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(st.total_created.load(Ordering::SeqCst), 1);
    h2.abort();
    let _ = h2.await;
    assert_eq!(st.total_created.load(Ordering::SeqCst), 1);

    h1.abort();
    let _ = h1.await;
    tokio::time::timeout(Duration::from_secs(3), deleted_1)
        .await
        .expect("claim 1 deleted after abort");
    runner_a.drain_claim_cleanups(Duration::from_secs(3)).await;

    st.ready.store(true, Ordering::SeqCst);
    let out3 = tokio::time::timeout(
        Duration::from_secs(5),
        runner_a.execute_step(&ws_dir, &step),
    )
    .await
    .expect("task 3 must not block on leaked permit")
    .expect("task 3 succeeds");
    assert_eq!(out3.exit_code, 0);

    // Sub-case B: shutdown watch signal promptly terminates queued and active waiters cleanly.
    st.ready.store(false, Ordering::SeqCst);
    st.total_created.store(0, Ordering::SeqCst);
    st.total_deleted.store(0, Ordering::SeqCst);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let runner_b = Arc::new(
        K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k8s_addr}"),
                namespace: "sumex-system".into(),
                warm_pool: "sumex-kata-pool".into(),
                bearer_token: "shutdown_tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port,
                control_plane_advertise_url: format!("http://{reg_addr}"),
                claim_timeout: Duration::from_secs(10),
                worker_auth_token: None,
            },
            registry,
        )
        .expect("runner_b")
        .with_max_concurrent_claims(1)
        .with_shutdown(shutdown_rx),
    );

    let created_a = st.created.notified();
    let ha = tokio::spawn({
        let r = Arc::clone(&runner_b);
        let ws = ws_dir.clone();
        let s = step.clone();
        async move { r.execute_step(&ws, &s).await }
    });
    tokio::time::timeout(Duration::from_secs(2), created_a)
        .await
        .expect("claim A created");

    let hb = tokio::spawn({
        let r = Arc::clone(&runner_b);
        let ws = ws_dir.clone();
        let s = step.clone();
        async move { r.execute_step(&ws, &s).await }
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(st.total_created.load(Ordering::SeqCst), 1);

    shutdown_tx.send(true).expect("send shutdown");

    let err_b = tokio::time::timeout(Duration::from_secs(2), hb)
        .await
        .expect("queued task B exits promptly on shutdown")
        .expect("join B")
        .expect_err("task B returns shutdown error");
    assert!(
        err_b.to_string().contains("shutting down"),
        "expected shutdown message for queued task B, got: {err_b}"
    );
    assert_eq!(
        st.total_created.load(Ordering::SeqCst),
        1,
        "queued task B must never create a claim after shutdown"
    );

    let err_a = tokio::time::timeout(Duration::from_secs(2), ha)
        .await
        .expect("active task A exits promptly on shutdown")
        .expect("join A")
        .expect_err("task A returns shutdown error");
    assert!(
        err_a.to_string().contains("shutting down"),
        "expected shutdown message for active task A, got: {err_a}"
    );
    assert_eq!(
        st.total_deleted.load(Ordering::SeqCst),
        1,
        "active task A must clean up its claim on shutdown"
    );

    let err_after = tokio::time::timeout(
        Duration::from_secs(1),
        runner_b.execute_step(&ws_dir, &step),
    )
    .await
    .expect("post-shutdown call returns immediately")
    .expect_err("post-shutdown call errors");
    assert!(
        err_after.to_string().contains("shutting down"),
        "expected shutdown error after shutdown=true, got: {err_after}"
    );
    assert_eq!(st.total_created.load(Ordering::SeqCst), 1);
}
