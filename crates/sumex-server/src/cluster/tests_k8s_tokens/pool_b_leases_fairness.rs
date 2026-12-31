// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn wave_c3_pool_b_lease_channel_ceiling_and_slot_pacing() {
    use crate::cluster::tests::mk_test_step;
    use axum::http::StatusCode;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Notify;

    // (a) WorkerNodeServiceImpl::ping advertises max_slots clamped to >= 1.
    let l1_dir = tempfile::tempdir().unwrap();
    let l1_cas = Arc::new(L1CasStore::open(l1_dir.path()).unwrap());
    let svc_zero = WorkerNodeServiceImpl::new(
        "w0".into(),
        Arc::new(LocalIsolatedRunner),
        l1_cas.clone(),
        0,
    );
    let ping_zero = pb::worker_node_service_server::WorkerNodeService::ping(
        &svc_zero,
        Request::new(pb::WorkerPingRequest {}),
    )
    .await
    .unwrap()
    .into_inner();
    assert_eq!(ping_zero.max_slots, 1);

    let svc_three =
        WorkerNodeServiceImpl::new("w3".into(), Arc::new(LocalIsolatedRunner), l1_cas, 3);
    let ping_three = pb::worker_node_service_server::WorkerNodeService::ping(
        &svc_three,
        Request::new(pb::WorkerPingRequest {}),
    )
    .await
    .unwrap()
    .into_inner();
    assert_eq!(ping_three.max_slots, 3);

    // (b) dispatch_slots_for_worker fails closed: maps 0 -> Semaphore(1) and N > 0 -> Semaphore(N).
    assert_eq!(dispatch_slots_for_worker(0).available_permits(), 1);
    assert_eq!(dispatch_slots_for_worker(1).available_permits(), 1);
    assert_eq!(dispatch_slots_for_worker(3).available_permits(), 3);

    #[derive(Clone)]
    struct PacingK8sState {
        ips: Vec<String>,
        creates: Arc<AtomicUsize>,
        deletes: Arc<AtomicUsize>,
        claims: Arc<tokio::sync::Mutex<HashMap<String, (String, String)>>>,
    }

    async fn p_create(
        axum::extract::State(st): axum::extract::State<PacingK8sState>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let name = body
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let idx = st.creates.fetch_add(1, Ordering::SeqCst);
        let sb = format!("kata-pace-{}", idx + 1);
        let ip = st
            .ips
            .get(idx)
            .or_else(|| st.ips.last())
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".into());
        st.claims
            .lock()
            .await
            .insert(name.clone(), (sb.clone(), ip.clone()));
        (
            StatusCode::CREATED,
            Json(json!({
                "metadata": { "name": name },
                "status": {
                    "conditions": [{ "type": "Ready", "status": "True" }],
                    "sandbox": { "name": sb, "podIPs": [ip] }
                }
            })),
        )
    }

    async fn p_get(
        axum::extract::State(st): axum::extract::State<PacingK8sState>,
        AxumPath(name): AxumPath<String>,
    ) -> (StatusCode, Json<Value>) {
        if let Some((sb, ip)) = st.claims.lock().await.get(&name).cloned() {
            (
                StatusCode::OK,
                Json(json!({
                    "metadata": { "name": name },
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": sb, "podIPs": [ip] }
                    }
                })),
            )
        } else {
            (StatusCode::NOT_FOUND, Json(json!({})))
        }
    }

    async fn p_delete(
        axum::extract::State(st): axum::extract::State<PacingK8sState>,
        AxumPath(name): AxumPath<String>,
    ) -> StatusCode {
        st.deletes.fetch_add(1, Ordering::SeqCst);
        st.claims.lock().await.remove(&name);
        StatusCode::OK
    }

    struct PacingWorker {
        worker_id: String,
        max_slots: u32,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        entered: Arc<Notify>,
        gate: Arc<Notify>,
        step_log: Arc<std::sync::Mutex<Vec<(String, String)>>>,
    }

    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for PacingWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: self.worker_id.clone(),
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
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
            self.step_log
                .lock()
                .unwrap()
                .push((spec.id.clone(), self.worker_id.clone()));
            self.entered.notify_waiters();

            let res = match spec.id.as_str() {
                "c-short" => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Ok(())
                }
                "c-long-ok" | "c-long-timeout" => {
                    tokio::time::sleep(Duration::from_millis(800)).await;
                    Ok(())
                }
                "d-par-1" | "d-par-2" => {
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    Ok(())
                }
                "e-rel-1" | "e-shut-1" => {
                    self.gate.notified().await;
                    Ok(())
                }
                "e-evict-1" => {
                    self.gate.notified().await;
                    Err(Status::unavailable("simulated slot failure"))
                }
                _ => Ok(()),
            };

            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            res?;
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 5,
                vm_boot_ms: 0,
                runner_backend: "remote:local_isolated".into(),
                worker_id: self.worker_id.clone(),
                ..Default::default()
            }))
        }
    }

    let mk_paced_step = |id: &str, timeout_ms: u64| {
        let mut s = mk_test_step(id, vec!["true"]);
        s.resources.timeout_ms = timeout_ms;
        s
    };
    let mk_k8s_runner =
        |api_url: String,
         worker_port: u16,
         reg: Arc<WorkerRegistry>,
         metrics: Option<Arc<crate::metrics::MetricsRegistry>>| {
            let r = K8sSandboxPoolRunner::new(
                K8sSandboxConfig {
                    api_url,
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
                reg,
            )
            .unwrap()
            .with_rpc_timeout_overhead(Duration::from_millis(50))
            .with_claim_queue_timeout(Duration::from_secs(5))
            .with_run_scoped_leases(true);
            if let Some(m) = metrics {
                r.attach_metrics(m);
            }
            Arc::new(r)
        };
    let spawn_k8s = |ips: Vec<String>| async move {
        let st = PacingK8sState {
            ips,
            creates: Arc::new(AtomicUsize::new(0)),
            deletes: Arc::new(AtomicUsize::new(0)),
            claims: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        };
        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(p_create),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(p_get).delete(p_delete),
            )
            .with_state(st.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (st, url, srv)
    };

    let cas_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(cas_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let ws = tempfile::tempdir().unwrap();

    // (c) Bug 1 regression: cached Channel uses MAX_EXECUTE_RPC_TIMEOUT ceiling, while
    // per-step timeouts remain enforced via Request::set_timeout.
    let wa_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wa_port = wa_listener.local_addr().unwrap().port();
    let in_flight_c = Arc::new(AtomicUsize::new(0));
    let max_in_flight_c = Arc::new(AtomicUsize::new(0));
    let entered_c = Arc::new(Notify::new());
    let gate_c = Arc::new(Notify::new());
    let step_log_c = Arc::new(std::sync::Mutex::new(Vec::new()));
    let wa_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(PacingWorker {
                    worker_id: "worker-a".into(),
                    max_slots: 1,
                    in_flight: in_flight_c,
                    max_in_flight: max_in_flight_c,
                    entered: entered_c,
                    gate: gate_c,
                    step_log: step_log_c,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(wa_listener))
            .await;
    });
    let (st_c, url_c, k8s_c) = spawn_k8s(vec!["127.0.0.1".into()]).await;
    let runner_c = mk_k8s_runner(url_c, wa_port, registry.clone(), None);
    let ctx_c = StepDispatchContext {
        run_id: Some("run_ceiling".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    runner_c
        .execute_step_with_context(ws.path(), &mk_paced_step("c-short", 400), &ctx_c)
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(10),
        runner_c.execute_step_with_context(ws.path(), &mk_paced_step("c-long-ok", 5000), &ctx_c),
    )
    .await
    .expect("c-long-ok must finish within 10s")
    .unwrap();
    assert_eq!(st_c.creates.load(Ordering::SeqCst), 1);
    assert_eq!(st_c.deletes.load(Ordering::SeqCst), 0);
    let timeout_err = tokio::time::timeout(
        Duration::from_secs(10),
        runner_c.execute_step_with_context(
            ws.path(),
            &mk_paced_step("c-long-timeout", 100),
            &ctx_c,
        ),
    )
    .await
    .expect("c-long-timeout must finish within 10s")
    .unwrap_err()
    .to_string();
    assert!(
        timeout_err.contains("exceeded gRPC RPC timeout"),
        "got: {timeout_err}"
    );
    assert_eq!(st_c.deletes.load(Ordering::SeqCst), 1);
    k8s_c.abort();
    wa_srv.abort();

    // (d) Bug 2 regression: two parallel steps on max_slots=1 execute sequentially behind
    // dispatch_slots so neither starts its per-step RPC deadline while queued.
    let wd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wd_port = wd_listener.local_addr().unwrap().port();
    let in_flight_d = Arc::new(AtomicUsize::new(0));
    let max_in_flight_d = Arc::new(AtomicUsize::new(0));
    let max_in_flight_d_check = max_in_flight_d.clone();
    let wd_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(PacingWorker {
                    worker_id: "worker-d".into(),
                    max_slots: 1,
                    in_flight: in_flight_d,
                    max_in_flight: max_in_flight_d,
                    entered: Arc::new(Notify::new()),
                    gate: Arc::new(Notify::new()),
                    step_log: Arc::new(std::sync::Mutex::new(Vec::new())),
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(wd_listener))
            .await;
    });
    let (st_d, url_d, k8s_d) = spawn_k8s(vec!["127.0.0.1".into()]).await;
    let metrics_d = Arc::new(crate::metrics::MetricsRegistry::new());
    let runner_d = mk_k8s_runner(url_d, wd_port, registry.clone(), Some(metrics_d.clone()));
    let ctx_d = StepDispatchContext {
        run_id: Some("run_pace".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let d1 = mk_paced_step("d-par-1", 2200);
    let d2 = mk_paced_step("d-par-2", 2200);
    let (rd1, rd2) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            runner_d.execute_step_with_context(ws.path(), &d1, &ctx_d),
            runner_d.execute_step_with_context(ws.path(), &d2, &ctx_d),
        )
    })
    .await
    .expect("wave_c3 parallel steps on max_slots=1 must finish within 10s");
    assert_eq!(rd1.unwrap().exit_code, 0);
    assert_eq!(rd2.unwrap().exit_code, 0);
    assert_eq!(st_d.creates.load(Ordering::SeqCst), 1);
    assert_eq!(max_in_flight_d_check.load(Ordering::SeqCst), 1);
    let prom_d = metrics_d.render_prometheus(&sumex_core::FinOpsSummary::default());
    assert!(
        prom_d.contains("sumex_pool_b_lease_reuses_total 1"),
        "prom: {prom_d}"
    );
    runner_d.release_run_lease("run_pace").await;
    k8s_d.abort();
    wd_srv.abort();

    // (e) Queue wakeups on release_run_lease, failed-claim eviction, and shutdown.
    let (we1_listener, we2_listener, we_port) = bind_loopback_pair().await;
    let entered_e = Arc::new(Notify::new());
    let gate_e = Arc::new(Notify::new());
    let step_log_e = Arc::new(std::sync::Mutex::new(Vec::new()));
    let entered_e1 = entered_e.clone();
    let gate_e1 = gate_e.clone();
    let step_log_e1 = step_log_e.clone();
    let we1_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(PacingWorker {
                    worker_id: "worker-a".into(),
                    max_slots: 1,
                    in_flight: Arc::new(AtomicUsize::new(0)),
                    max_in_flight: Arc::new(AtomicUsize::new(0)),
                    entered: entered_e1,
                    gate: gate_e1,
                    step_log: step_log_e1,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(we1_listener))
            .await;
    });
    let step_log_e2 = step_log_e.clone();
    let we2_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(PacingWorker {
                    worker_id: "worker-b".into(),
                    max_slots: 1,
                    in_flight: Arc::new(AtomicUsize::new(0)),
                    max_in_flight: Arc::new(AtomicUsize::new(0)),
                    entered: Arc::new(Notify::new()),
                    gate: Arc::new(Notify::new()),
                    step_log: step_log_e2,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(we2_listener))
            .await;
    });

    // (e1) release_run_lease wakes queued waiter -> fails with "already released".
    let (_st_e1, url_e1, k8s_e1) = spawn_k8s(vec!["127.0.0.1".into()]).await;
    let runner_e1 = mk_k8s_runner(url_e1, we_port, registry.clone(), None);
    let ctx_e1 = StepDispatchContext {
        run_id: Some("run_rel_wake".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let r1 = runner_e1.clone();
    let r2 = runner_e1.clone();
    let ws1 = ws.path().to_path_buf();
    let ws2 = ws.path().to_path_buf();
    let c1 = ctx_e1.clone();
    let c2 = ctx_e1.clone();
    let entered_rel = entered_e.notified();
    tokio::pin!(entered_rel);
    entered_rel.as_mut().enable();
    let h_rel_1 = tokio::spawn(async move {
        r1.execute_step_with_context(&ws1, &mk_paced_step("e-rel-1", 5000), &c1)
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered_rel)
        .await
        .expect("worker-a must enter step");
    let h_rel_2 = tokio::spawn(async move {
        r2.execute_step_with_context(&ws2, &mk_paced_step("e-rel-2", 5000), &c2)
            .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    runner_e1.release_run_lease("run_rel_wake").await;
    let rel_2_err = tokio::time::timeout(Duration::from_secs(10), h_rel_2)
        .await
        .expect("queued waiter must wake on release_run_lease")
        .unwrap()
        .unwrap_err()
        .to_string();
    assert!(rel_2_err.contains("already released"), "got: {rel_2_err}");
    gate_e.notify_waiters();
    assert_eq!(h_rel_1.await.unwrap().unwrap().exit_code, 0);
    k8s_e1.abort();

    // (e2) failed claim closes dispatch_slots before dropping permit so queued waiter
    // acquires a replacement claim and never executes on the failed worker-a.
    step_log_e.lock().unwrap().clear();
    let (st_e2, url_e2, k8s_e2) = spawn_k8s(vec!["127.0.0.1".into(), "127.0.0.2".into()]).await;
    let runner_e2 = mk_k8s_runner(url_e2, we_port, registry.clone(), None);
    let ctx_e2 = StepDispatchContext {
        run_id: Some("run_evict_wake".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let r1 = runner_e2.clone();
    let r2 = runner_e2.clone();
    let ws1 = ws.path().to_path_buf();
    let ws2 = ws.path().to_path_buf();
    let c1 = ctx_e2.clone();
    let c2 = ctx_e2.clone();
    let entered_ev = entered_e.notified();
    tokio::pin!(entered_ev);
    entered_ev.as_mut().enable();
    let h_ev_1 = tokio::spawn(async move {
        r1.execute_step_with_context(&ws1, &mk_paced_step("e-evict-1", 5000), &c1)
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered_ev)
        .await
        .expect("worker-a must enter step");
    let h_ev_2 = tokio::spawn(async move {
        r2.execute_step_with_context(&ws2, &mk_paced_step("e-evict-2", 5000), &c2)
            .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    gate_e.notify_waiters();
    assert!(h_ev_1.await.unwrap().is_err());
    let ev_2_out = tokio::time::timeout(Duration::from_secs(10), h_ev_2)
        .await
        .expect("queued waiter must wake and retry on fresh claim")
        .unwrap()
        .unwrap();
    assert_eq!(ev_2_out.worker_id.as_deref(), Some("worker-b"));
    assert_eq!(st_e2.creates.load(Ordering::SeqCst), 2);
    let log_snapshot = step_log_e.lock().unwrap().clone();
    assert!(
        !log_snapshot.contains(&("e-evict-2".into(), "worker-a".into())),
        "e-evict-2 must not run on failed worker-a: {log_snapshot:?}"
    );
    assert!(log_snapshot.contains(&("e-evict-2".into(), "worker-b".into())));
    runner_e2.release_run_lease("run_evict_wake").await;
    k8s_e2.abort();

    // (e3) shutdown signal wakes queued waiter -> fails with "shutting down".
    let (_st_e3, url_e3, k8s_e3) = spawn_k8s(vec!["127.0.0.1".into()]).await;
    let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
    let mut runner_e3_raw = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: url_e3,
            namespace: "ns".into(),
            warm_pool: "kata-pool".into(),
            bearer_token: "tok".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: we_port,
            control_plane_advertise_url: "http://127.0.0.1:1".into(),
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap()
    .with_rpc_timeout_overhead(Duration::from_millis(50))
    .with_claim_queue_timeout(Duration::from_secs(5))
    .with_run_scoped_leases(true);
    runner_e3_raw.shutdown_rx = Some(shut_rx);
    let runner_e3 = Arc::new(runner_e3_raw);
    let ctx_e3 = StepDispatchContext {
        run_id: Some("run_shut_wake".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let r1 = runner_e3.clone();
    let r2 = runner_e3.clone();
    let ws1 = ws.path().to_path_buf();
    let ws2 = ws.path().to_path_buf();
    let c1 = ctx_e3.clone();
    let c2 = ctx_e3.clone();
    let entered_sh = entered_e.notified();
    tokio::pin!(entered_sh);
    entered_sh.as_mut().enable();
    let h_sh_1 = tokio::spawn(async move {
        r1.execute_step_with_context(&ws1, &mk_paced_step("e-shut-1", 5000), &c1)
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered_sh)
        .await
        .expect("worker-a must enter step");
    let h_sh_2 = tokio::spawn(async move {
        r2.execute_step_with_context(&ws2, &mk_paced_step("e-shut-2", 5000), &c2)
            .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    shut_tx.send(true).unwrap();
    let sh_2_err = tokio::time::timeout(Duration::from_secs(10), h_sh_2)
        .await
        .expect("queued waiter must wake on shutdown")
        .unwrap()
        .unwrap_err()
        .to_string();
    assert!(sh_2_err.contains("shutting down"), "got: {sh_2_err}");
    gate_e.notify_waiters();
    assert_eq!(h_sh_1.await.unwrap().unwrap().exit_code, 0);
    runner_e3.release_run_lease("run_shut_wake").await;
    k8s_e3.abort();
    we1_srv.abort();
    we2_srv.abort();
}

#[tokio::test]
async fn issue_274_pool_b_intra_run_parallelism_fairness_eviction_and_multi_slot() {
    use crate::cluster::tests::mk_test_step;
    use tokio::sync::Notify;

    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let ws = tempfile::tempdir().unwrap();
    std::fs::write(ws.path().join("README.md"), b"issue-274").unwrap();

    // 1. Pure helpers & exact boundary assertions.
    let base_cfg = || K8sSandboxConfig {
        api_url: "http://127.0.0.1:1".into(),
        namespace: "ns".into(),
        warm_pool: "kata-pool".into(),
        bearer_token: "tok".into(),
        token_file: None,
        ca_cert_pem: None,
        worker_port: 50052,
        control_plane_advertise_url: "http://127.0.0.1:1".into(),
        claim_timeout: Duration::from_secs(5),
        worker_auth_token: None,
    };
    let r_cap = K8sSandboxPoolRunner::new(base_cfg(), registry.clone())
        .unwrap()
        .with_max_concurrent_claims(4)
        .with_max_claims_per_run(2);
    assert_eq!(r_cap.max_claims_per_run(), 2);
    assert_eq!(r_cap.effective_max_claims_per_run(), 2);
    let r_clamped = K8sSandboxPoolRunner::new(base_cfg(), registry.clone())
        .unwrap()
        .with_max_concurrent_claims(2)
        .with_max_claims_per_run(5);
    assert_eq!(r_clamped.max_claims_per_run(), 5);
    assert_eq!(r_clamped.effective_max_claims_per_run(), 2);
    let r_zero = K8sSandboxPoolRunner::new(base_cfg(), registry.clone())
        .unwrap()
        .with_max_concurrent_claims(2)
        .with_max_claims_per_run(0);
    assert_eq!(r_zero.max_claims_per_run(), 1);
    assert_eq!(r_zero.effective_max_claims_per_run(), 1);
    let r_one_global = K8sSandboxPoolRunner::new(base_cfg(), registry.clone())
        .unwrap()
        .with_max_concurrent_claims(1)
        .with_max_claims_per_run(3);
    assert_eq!(r_one_global.effective_max_claims_per_run(), 1);

    assert!(can_scale_out_run_lease(0, 0, 1, 0));
    assert!(can_scale_out_run_lease(0, 1, 2, 0));
    assert!(can_scale_out_run_lease(1, 0, 2, 0));
    assert!(!can_scale_out_run_lease(1, 1, 2, 0));
    assert!(!can_scale_out_run_lease(2, 0, 2, 0));
    assert!(!can_scale_out_run_lease(1, 0, 2, 1));
    assert!(!can_scale_out_run_lease(0, 1, 2, 1));
    assert!(!can_scale_out_run_lease(usize::MAX, 1, usize::MAX, 0));

    assert!(should_yield_surplus_claim(2, 1, 1, true));
    assert!(should_yield_surplus_claim(2, 1, 1, false));
    assert!(should_yield_surplus_claim(3, 1, 2, false));
    assert!(should_yield_surplus_claim(1, 1, 1, true));
    assert!(!should_yield_surplus_claim(1, 1, 1, false));
    assert!(!should_yield_surplus_claim(0, 1, 1, true));
    assert!(!should_yield_surplus_claim(2, 2, 1, true));
    assert!(!should_yield_surplus_claim(2, 0, 1, true));
    assert!(!should_yield_surplus_claim(2, 1, 0, true));
    assert!(!should_yield_surplus_claim(1, 1, 0, true));
    assert!(!should_yield_surplus_claim(1, 2, 1, true));

    assert!(should_listen_global_permit(0, 1));
    assert!(should_listen_global_permit(1, 2));
    assert!(!should_listen_global_permit(2, 2));
    assert!(!should_listen_global_permit(3, 2));

    // Direct RAII guard checks (InFlightStepGuard, PendingClaimGuard, LeaseSlotGuard).
    let if_cnt = Arc::new(AtomicUsize::new(0));
    let if_g = InFlightStepGuard::enter(Arc::clone(&if_cnt));
    assert_eq!(if_cnt.load(Ordering::Acquire), 1);
    drop(if_g);
    assert_eq!(if_cnt.load(Ordering::Acquire), 0);

    let lease_g = Arc::new(RunSandboxLease::default());
    lease_g.state.lock().unwrap().pending_claims = 2;
    let armed_notify = lease_g.notify.notified();
    tokio::pin!(armed_notify);
    armed_notify.as_mut().enable();
    let pg_armed = PendingClaimGuard::enter(Arc::clone(&lease_g));
    drop(pg_armed);
    assert_eq!(lease_g.state.lock().unwrap().pending_claims, 1);
    tokio::time::timeout(Duration::from_millis(200), armed_notify)
        .await
        .expect("armed PendingClaimGuard must notify waiters");

    lease_g.state.lock().unwrap().pending_claims = 2;
    let disarmed_notify = lease_g.notify.notified();
    tokio::pin!(disarmed_notify);
    disarmed_notify.as_mut().enable();
    let mut pg_disarmed = PendingClaimGuard::enter(Arc::clone(&lease_g));
    pg_disarmed.disarm();
    drop(pg_disarmed);
    assert_eq!(lease_g.state.lock().unwrap().pending_claims, 2);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), disarmed_notify)
            .await
            .is_err(),
        "disarmed PendingClaimGuard must not notify waiters"
    );

    let slot_sem = Arc::new(tokio::sync::Semaphore::new(1));
    let slot_if = Arc::new(AtomicUsize::new(0));
    let slot_notify = lease_g.notify.notified();
    tokio::pin!(slot_notify);
    slot_notify.as_mut().enable();
    let sg_normal = LeaseSlotGuard::new(
        Some(slot_sem.clone().try_acquire_owned().unwrap()),
        InFlightStepGuard::enter(Arc::clone(&slot_if)),
        Arc::clone(&lease_g),
    );
    assert_eq!(slot_sem.available_permits(), 0);
    assert_eq!(slot_if.load(Ordering::Acquire), 1);
    drop(sg_normal);
    assert_eq!(slot_sem.available_permits(), 1);
    assert_eq!(slot_if.load(Ordering::Acquire), 0);
    tokio::time::timeout(Duration::from_millis(200), slot_notify)
        .await
        .expect("normal LeaseSlotGuard must notify waiters");

    let supp_notify = lease_g.notify.notified();
    tokio::pin!(supp_notify);
    supp_notify.as_mut().enable();
    let mut sg_supp = LeaseSlotGuard::new(
        Some(slot_sem.clone().try_acquire_owned().unwrap()),
        InFlightStepGuard::enter(Arc::clone(&slot_if)),
        Arc::clone(&lease_g),
    );
    sg_supp.suppress_notify();
    drop(sg_supp);
    assert_eq!(slot_sem.available_permits(), 1);
    assert_eq!(slot_if.load(Ordering::Acquire), 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), supp_notify)
            .await
            .is_err(),
        "suppressed LeaseSlotGuard must not notify waiters"
    );

    // Synthetic ActiveRunClaim selection checks (least-loaded preference, full, closed, None).
    let mk_dummy_claim = |name: &str, max_slots: u32, in_flight: usize| {
        let ch = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let tokens =
            Arc::new(K8sTokenProvider::new("tok".into(), None, Duration::from_secs(60)).unwrap());
        let mut guard = SandboxClaimGuard::new(
            reqwest::Client::new(),
            "http://127.0.0.1:1/claim".into(),
            tokens,
            name.into(),
        );
        guard.disarm();
        let counter = Arc::new(AtomicU64::new(0));
        Arc::new(ActiveRunClaim {
            claim_name: name.into(),
            sandbox_name: name.into(),
            client: pb::worker_node_service_client::WorkerNodeServiceClient::new(ch),
            dispatch_slots: Some(dispatch_slots_for_worker(max_slots)),
            in_flight_steps: Arc::new(AtomicUsize::new(in_flight)),
            draining_for_yield: AtomicBool::new(false),
            evict_when_idle: AtomicBool::new(false),
            in_flight_guard: std::sync::Mutex::new(Some(ClaimsInFlightGuard::enter(counter))),
            guard: std::sync::Mutex::new(Some(guard)),
        })
    };
    let ca = mk_dummy_claim("sb-a", 3, 2);
    let cb = mk_dummy_claim("sb-b", 1, 0);
    let (sel1, hold_b) = select_claim_with_free_slot(&[Arc::clone(&ca), Arc::clone(&cb)]).unwrap();
    assert_eq!(sel1.sandbox_name, "sb-b");
    let (sel2, _p2) = select_claim_with_free_slot(&[Arc::clone(&ca), Arc::clone(&cb)]).unwrap();
    assert_eq!(sel2.sandbox_name, "sb-a");
    ca.dispatch_slots.as_ref().unwrap().close();
    assert!(select_claim_with_free_slot(&[Arc::clone(&ca), Arc::clone(&cb)]).is_none());
    let cc = mk_dummy_claim("sb-c", 0, 5);
    let (sel3, p3) =
        select_claim_with_free_slot(&[Arc::clone(&ca), Arc::clone(&cb), Arc::clone(&cc)]).unwrap();
    assert_eq!(sel3.sandbox_name, "sb-c");
    assert!(p3.is_some());
    assert!(
        select_claim_with_free_slot(&[Arc::clone(&ca), Arc::clone(&cb), Arc::clone(&cc)]).is_none()
    );
    drop(p3);
    drop(hold_b);

    // Shared mock K8s API with optional create gate for release-during-boot & cancellation tests.
    #[derive(Clone)]
    struct ParallelK8sState {
        ips: Vec<String>,
        creates: Arc<AtomicUsize>,
        deletes: Arc<AtomicUsize>,
        claims: Arc<tokio::sync::Mutex<HashMap<String, (String, String)>>>,
        create_entered: Option<Arc<Notify>>,
        create_gate: Option<Arc<Notify>>,
    }
    async fn par_create(
        axum::extract::State(st): axum::extract::State<ParallelK8sState>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let name = body
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let idx = st.creates.fetch_add(1, Ordering::SeqCst);
        let sb = format!("kata-par-{}", idx + 1);
        let ip = st
            .ips
            .get(idx % st.ips.len())
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".into());
        st.claims
            .lock()
            .await
            .insert(name.clone(), (sb.clone(), ip.clone()));
        if let Some(entered) = &st.create_entered {
            entered.notify_one();
        }
        if let Some(gate) = &st.create_gate {
            gate.notified().await;
        }
        (
            StatusCode::CREATED,
            Json(json!({
                "metadata": { "name": name },
                "status": {
                    "conditions": [{ "type": "Ready", "status": "True" }],
                    "sandbox": { "name": sb, "podIPs": [ip] }
                }
            })),
        )
    }
    async fn par_get(
        axum::extract::State(st): axum::extract::State<ParallelK8sState>,
        AxumPath(name): AxumPath<String>,
    ) -> (StatusCode, Json<Value>) {
        if let Some((sb, ip)) = st.claims.lock().await.get(&name).cloned() {
            (
                StatusCode::OK,
                Json(json!({
                    "metadata": { "name": name },
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": sb, "podIPs": [ip] }
                    }
                })),
            )
        } else {
            (StatusCode::NOT_FOUND, Json(json!({})))
        }
    }
    async fn par_delete(
        axum::extract::State(st): axum::extract::State<ParallelK8sState>,
        AxumPath(name): AxumPath<String>,
    ) -> StatusCode {
        st.deletes.fetch_add(1, Ordering::SeqCst);
        st.claims.lock().await.remove(&name);
        StatusCode::OK
    }
    let spawn_par_k8s = |ips: Vec<String>,
                         create_entered: Option<Arc<Notify>>,
                         create_gate: Option<Arc<Notify>>| async move {
        let st = ParallelK8sState {
            ips,
            creates: Arc::new(AtomicUsize::new(0)),
            deletes: Arc::new(AtomicUsize::new(0)),
            claims: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            create_entered,
            create_gate,
        };
        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(par_create),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(par_get).delete(par_delete),
            )
            .with_state(st.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (st, format!("http://{addr}"), task)
    };

    struct ParWorker {
        worker_id: String,
        max_slots: u32,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        barrier: Arc<tokio::sync::Barrier>,
        a1_entered: Arc<Notify>,
        a1_gate: Arc<Notify>,
        a2_entered: Arc<Notify>,
        a2_gate: Arc<Notify>,
        b_done: Arc<std::sync::atomic::AtomicBool>,
        a1_still_running_when_b_done: Arc<std::sync::atomic::AtomicBool>,
        step_log: Arc<std::sync::Mutex<Vec<(String, String)>>>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for ParWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: self.worker_id.clone(),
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
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
            self.step_log
                .lock()
                .unwrap()
                .push((spec.id.clone(), self.worker_id.clone()));
            let res = match spec.id.as_str() {
                "par-bar-1" | "par-bar-2" | "ms-1" | "ms-2" => {
                    self.barrier.wait().await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    Ok(())
                }
                "fair-a1" => {
                    self.a1_entered.notify_one();
                    self.a1_gate.notified().await;
                    self.a1_still_running_when_b_done
                        .store(self.b_done.load(Ordering::SeqCst), Ordering::SeqCst);
                    Ok(())
                }
                "fair-a2" => {
                    self.a2_entered.notify_one();
                    self.a2_gate.notified().await;
                    Ok(())
                }
                "fair-b" => {
                    self.b_done.store(true, Ordering::SeqCst);
                    Ok(())
                }
                "err-one" => Err(Status::unavailable("simulated claim failure")),
                _ => Ok(()),
            };
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            res?;
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: 5,
                vm_boot_ms: 0,
                runner_backend: "remote:local_isolated".into(),
                worker_id: self.worker_id.clone(),
                ..Default::default()
            }))
        }
    }
    let mk_step_274 = |id: &str| {
        let mut s = mk_test_step(id, vec!["true"]);
        s.resources.timeout_ms = 5000;
        s
    };
    let mk_runner_274 = |api_url: String, port: u16, global: usize, per_run: usize| {
        let mut cfg = base_cfg();
        cfg.api_url = api_url;
        cfg.worker_port = port;
        Arc::new(
            K8sSandboxPoolRunner::new(cfg, registry.clone())
                .unwrap()
                .with_rpc_timeout_overhead(Duration::from_millis(50))
                .with_claim_queue_timeout(Duration::from_secs(5))
                .with_run_scoped_leases(true)
                .with_max_concurrent_claims(global)
                .with_max_claims_per_run(per_run),
        )
    };
    let spawn_pair_workers = |max_slots: u32| async move {
        let (l1, l2, port) = bind_loopback_pair().await;
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let a1_entered = Arc::new(Notify::new());
        let a1_gate = Arc::new(Notify::new());
        let a2_entered = Arc::new(Notify::new());
        let a2_gate = Arc::new(Notify::new());
        let b_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let a1_running = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let step_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let w1_svc = ParWorker {
            worker_id: "worker-1".into(),
            max_slots,
            in_flight: in_flight.clone(),
            max_in_flight: max_in_flight.clone(),
            barrier: barrier.clone(),
            a1_entered: a1_entered.clone(),
            a1_gate: a1_gate.clone(),
            a2_entered: a2_entered.clone(),
            a2_gate: a2_gate.clone(),
            b_done: b_done.clone(),
            a1_still_running_when_b_done: a1_running.clone(),
            step_log: step_log.clone(),
        };
        let w2_svc = ParWorker {
            worker_id: "worker-2".into(),
            max_slots,
            in_flight,
            max_in_flight: max_in_flight.clone(),
            barrier,
            a1_entered: a1_entered.clone(),
            a1_gate: a1_gate.clone(),
            a2_entered: a2_entered.clone(),
            a2_gate: a2_gate.clone(),
            b_done,
            a1_still_running_when_b_done: a1_running.clone(),
            step_log: step_log.clone(),
        };
        let w1 = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(w1_svc))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(l1))
                .await;
        });
        let w2 = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(w2_svc))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(l2))
                .await;
        });
        (
            port,
            max_in_flight,
            a1_entered,
            a1_gate,
            a2_entered,
            a2_gate,
            a1_running,
            step_log,
            w1,
            w2,
        )
    };

    // 2. Intra-run multi-claim parallelism (global=3, per_run=2, max_slots=1).
    let (p2, max_if_2, _, _, _, _, _, log_2, w2a, w2b) = spawn_pair_workers(1).await;
    let (st2, url2, k2) =
        spawn_par_k8s(vec!["127.0.0.1".into(), "127.0.0.2".into()], None, None).await;
    let r2 = mk_runner_274(url2, p2, 3, 2);
    let ctx_par = StepDispatchContext {
        run_id: Some("run_par".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let s_pb1 = mk_step_274("par-bar-1");
    let s_pb2 = mk_step_274("par-bar-2");
    let s_p3 = mk_step_274("par-third");
    let (rp1, rp2, rp3) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            r2.execute_step_with_context(ws.path(), &s_pb1, &ctx_par),
            r2.execute_step_with_context(ws.path(), &s_pb2, &ctx_par),
            r2.execute_step_with_context(ws.path(), &s_p3, &ctx_par),
        )
    })
    .await
    .expect("2 parallel claims must pass barrier and reuse for 3rd step");
    assert_eq!(rp1.unwrap().exit_code, 0);
    assert_eq!(rp2.unwrap().exit_code, 0);
    assert_eq!(rp3.unwrap().exit_code, 0);
    assert_eq!(st2.creates.load(Ordering::SeqCst), 2);
    assert_eq!(max_if_2.load(Ordering::SeqCst), 2);
    let workers_used: std::collections::HashSet<String> = log_2
        .lock()
        .unwrap()
        .iter()
        .filter(|(id, _)| id.starts_with("par-bar-"))
        .map(|(_, w)| w.clone())
        .collect();
    assert_eq!(workers_used.len(), 2);
    r2.release_run_lease("run_par").await;
    assert_eq!(st2.deletes.load(Ordering::SeqCst), 2);
    assert_eq!(r2.pool_b_snapshot().claims_in_flight, 0);
    assert!(!r2.has_run_lease("run_par").await);
    k2.abort();
    w2a.abort();
    w2b.abort();

    // 3. Multi-slot single Kata worker (global=1, per_run=1, max_slots=2).
    let (p3, max_if_3, _, _, _, _, _, _, w3a, w3b) = spawn_pair_workers(2).await;
    let (st3, url3, k3) = spawn_par_k8s(vec!["127.0.0.1".into()], None, None).await;
    let r3 = mk_runner_274(url3, p3, 1, 1);
    let ctx_ms = StepDispatchContext {
        run_id: Some("run_multislot".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let s_ms1 = mk_step_274("ms-1");
    let s_ms2 = mk_step_274("ms-2");
    let (rm1, rm2) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            r3.execute_step_with_context(ws.path(), &s_ms1, &ctx_ms),
            r3.execute_step_with_context(ws.path(), &s_ms2, &ctx_ms),
        )
    })
    .await
    .expect("multi-slot Kata worker must run 2 steps concurrently on 1 claim");
    assert_eq!(rm1.unwrap().exit_code, 0);
    assert_eq!(rm2.unwrap().exit_code, 0);
    assert_eq!(st3.creates.load(Ordering::SeqCst), 1);
    assert_eq!(max_if_3.load(Ordering::SeqCst), 2);
    r3.release_run_lease("run_multislot").await;
    assert_eq!(st3.deletes.load(Ordering::SeqCst), 1);
    assert_eq!(r3.pool_b_snapshot().claims_in_flight, 0);
    k3.abort();
    w3a.abort();
    w3b.abort();

    // 4. Global fairness across concurrent repos (global=2, per_run=2, max_slots=1).
    let (p4, _, a1_ent, a1_gate, a2_ent, a2_gate, a1_saw_b, _, w4a, w4b) =
        spawn_pair_workers(1).await;
    let (st4, url4, k4) =
        spawn_par_k8s(vec!["127.0.0.1".into(), "127.0.0.2".into()], None, None).await;
    let r4 = mk_runner_274(url4, p4, 2, 2);
    let ctx_a = StepDispatchContext {
        run_id: Some("run_fair_a".into()),
        repo_id: "fike/repo-a".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let ctx_b = StepDispatchContext {
        run_id: Some("run_fair_b".into()),
        repo_id: "fike/repo-b".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let ra1 = r4.clone();
    let ra2 = r4.clone();
    let rb = r4.clone();
    let wsa1 = ws.path().to_path_buf();
    let wsa2 = ws.path().to_path_buf();
    let wsb = ws.path().to_path_buf();
    let ca1 = ctx_a.clone();
    let ca2 = ctx_a.clone();
    let cb_ctx = ctx_b.clone();
    let h_a1 = tokio::spawn(async move {
        ra1.execute_step_with_context(&wsa1, &mk_step_274("fair-a1"), &ca1)
            .await
    });
    let h_a2 = tokio::spawn(async move {
        ra2.execute_step_with_context(&wsa2, &mk_step_274("fair-a2"), &ca2)
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), a1_ent.notified())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), a2_ent.notified())
        .await
        .unwrap();
    assert_eq!(st4.creates.load(Ordering::SeqCst), 2);
    let h_b = tokio::spawn(async move {
        rb.execute_step_with_context(&wsb, &mk_step_274("fair-b"), &cb_ctx)
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while r4.claim_waiters.load(Ordering::Acquire) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("run_b must queue in claim_waiters");
    a2_gate.notify_one();
    assert_eq!(h_a2.await.unwrap().unwrap().exit_code, 0);
    // run_b must complete while fair-a1 is still held open on Claim 1.
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), h_b)
            .await
            .expect("run_a must yield surplus claim so run_b completes")
            .unwrap()
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(st4.creates.load(Ordering::SeqCst), 3);
    assert!(st4.deletes.load(Ordering::SeqCst) >= 1);
    a1_gate.notify_one();
    assert_eq!(h_a1.await.unwrap().unwrap().exit_code, 0);
    assert!(a1_saw_b.load(Ordering::SeqCst));
    r4.release_run_lease("run_fair_a").await;
    r4.release_run_lease("run_fair_b").await;
    assert_eq!(
        st4.creates.load(Ordering::SeqCst),
        st4.deletes.load(Ordering::SeqCst)
    );
    assert_eq!(r4.pool_b_snapshot().claims_in_flight, 0);
    k4.abort();
    w4a.abort();
    w4b.abort();

    // 5a. Partial failure evicts only the failed claim; healthy sibling remains reusable.
    let (p5, _, a1_ent_5, a1_gate_5, _, _, _, _, w5a, w5b) = spawn_pair_workers(1).await;
    let (st5, url5, k5) =
        spawn_par_k8s(vec!["127.0.0.1".into(), "127.0.0.2".into()], None, None).await;
    let r5 = mk_runner_274(url5, p5, 3, 2);
    let ctx_err = StepDispatchContext {
        run_id: Some("run_partial_err".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let r5_ok = r5.clone();
    let ws5 = ws.path().to_path_buf();
    let ctx5 = ctx_err.clone();
    let h_ok = tokio::spawn(async move {
        r5_ok
            .execute_step_with_context(&ws5, &mk_step_274("fair-a1"), &ctx5)
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), a1_ent_5.notified())
        .await
        .unwrap();
    let err_res = r5
        .execute_step_with_context(ws.path(), &mk_step_274("err-one"), &ctx_err)
        .await;
    assert!(err_res.is_err());
    assert_eq!(st5.creates.load(Ordering::SeqCst), 2);
    assert_eq!(st5.deletes.load(Ordering::SeqCst), 1);
    a1_gate_5.notify_one();
    assert_eq!(h_ok.await.unwrap().unwrap().exit_code, 0);
    assert_eq!(
        r5.execute_step_with_context(ws.path(), &mk_step_274("ok-after"), &ctx_err)
            .await
            .unwrap()
            .exit_code,
        0
    );
    assert_eq!(st5.creates.load(Ordering::SeqCst), 2);
    r5.evict_run_lease_claim("run_partial_err").await;
    assert_eq!(st5.deletes.load(Ordering::SeqCst), 2);
    assert_eq!(r5.pending_cleanup_task_count().await, 0);
    // Empty eviction must not emit spurious wakeups.
    let empty_lease = r5
        .run_leases
        .lock()
        .await
        .get("run_partial_err")
        .cloned()
        .unwrap();
    let empty_evict_notify = empty_lease.notify.notified();
    tokio::pin!(empty_evict_notify);
    empty_evict_notify.as_mut().enable();
    r5.evict_run_lease_claim("run_partial_err").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(20), empty_evict_notify)
            .await
            .is_err(),
        "evicting empty lease must not notify waiters"
    );
    r5.release_run_lease("run_partial_err").await;
    assert_eq!(st5.deletes.load(Ordering::SeqCst), 2);
    assert_eq!(r5.pool_b_snapshot().claims_in_flight, 0);
    k5.abort();
    w5a.abort();
    w5b.abort();

    // 5b. Release during boot deletes newly created claim and returns "already released".
    let (p6, _, _, _, _, _, _, _, w6a, w6b) = spawn_pair_workers(1).await;
    let create_entered = Arc::new(Notify::new());
    let create_gate = Arc::new(Notify::new());
    let (st6, url6, k6) = spawn_par_k8s(
        vec!["127.0.0.1".into()],
        Some(create_entered.clone()),
        Some(create_gate.clone()),
    )
    .await;
    let r6 = mk_runner_274(url6, p6, 2, 2);
    let ctx_boot_rel = StepDispatchContext {
        run_id: Some("run_boot_rel".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let rb_runner = r6.clone();
    let rb_ws = ws.path().to_path_buf();
    let h_boot = tokio::spawn(async move {
        rb_runner
            .execute_step_with_context(&rb_ws, &mk_step_274("boot-rel"), &ctx_boot_rel)
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), create_entered.notified())
        .await
        .unwrap();
    r6.release_run_lease("run_boot_rel").await;
    create_gate.notify_one();
    let boot_err = tokio::time::timeout(Duration::from_secs(5), h_boot)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err()
        .to_string();
    assert!(boot_err.contains("already released"), "got: {boot_err}");
    r6.drain_claim_cleanups(Duration::from_secs(5)).await;
    assert_eq!(st6.creates.load(Ordering::SeqCst), 1);
    assert_eq!(st6.deletes.load(Ordering::SeqCst), 1);
    assert_eq!(r6.pool_b_snapshot().claims_in_flight, 0);

    // 5c. Task cancellation while booting cleans up claim and wakes sibling waiter.
    let r7_entered = Arc::new(Notify::new());
    let r7_gate = Arc::new(Notify::new());
    let (st7, url7, k7) = spawn_par_k8s(
        vec!["127.0.0.1".into()],
        Some(r7_entered.clone()),
        Some(r7_gate.clone()),
    )
    .await;
    let r7 = mk_runner_274(url7, p6, 1, 1);
    let ctx_cancel = StepDispatchContext {
        run_id: Some("run_cancel".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    let rc = r7.clone();
    let wsc = ws.path().to_path_buf();
    let cc_ctx = ctx_cancel.clone();
    let h_cancel = tokio::spawn(async move {
        rc.execute_step_with_context(&wsc, &mk_step_274("cancel-me"), &cc_ctx)
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), r7_entered.notified())
        .await
        .unwrap();
    h_cancel.abort();
    let _ = h_cancel.await;
    r7_gate.notify_one();
    r7.drain_claim_cleanups(Duration::from_secs(5)).await;
    assert_eq!(st7.creates.load(Ordering::SeqCst), 1);
    assert_eq!(st7.deletes.load(Ordering::SeqCst), 1);
    assert_eq!(r7.pool_b_snapshot().claims_in_flight, 0);
    k6.abort();
    k7.abort();
    w6a.abort();
    w6b.abort();
}

#[tokio::test]
async fn issue_294_pool_b_slot_wait_resets_on_lease_progress_and_times_out_when_stalled() {
    assert_eq!(DEFAULT_K8S_CLAIM_QUEUE_TIMEOUT_SECS, 1800);

    struct SleepWorker {
        step_sleep_ms: Arc<std::sync::atomic::AtomicU64>,
        stalled_entered: Arc<tokio::sync::Notify>,
    }
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for SleepWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "sleep-worker".into(),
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
            if spec.id == "stall-1" {
                self.stalled_entered.notify_one();
            }
            let ms = self.step_sleep_ms.load(Ordering::Acquire);
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: vec![],
                duration_ms: ms,
                vm_boot_ms: 0,
                runner_backend: "remote:local_isolated".into(),
                worker_id: "sleep-worker".into(),
                ..Default::default()
            }))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let cas = sumex_core::CasStore::open(dir.path()).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    let step_sleep_ms = Arc::new(std::sync::atomic::AtomicU64::new(180));
    let stalled_entered = Arc::new(tokio::sync::Notify::new());
    let w_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_port = w_l.local_addr().unwrap().port();
    let (sm, se) = (step_sleep_ms.clone(), stalled_entered.clone());
    let w_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(SleepWorker {
                    step_sleep_ms: sm,
                    stalled_entered: se,
                }),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_l))
            .await;
    });
    let k8s_app = Router::new()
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
                        "sandbox": { "name": "sb-sleep", "podIPs": ["127.0.0.1"] }
                    }
                }))
            })
            .delete(|| async { StatusCode::OK }),
        );
    let k8s_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
        .with_claim_queue_timeout(Duration::from_millis(300)),
    );
    let ctx = StepDispatchContext {
        run_id: Some("run-294".into()),
        repo_id: "fike/sumex".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };

    // Case 1: 3 concurrent steps x 180ms on a 1-slot claim exceed 300ms total (~360ms wait
    // for the 3rd step), so all 3 succeed only if wait_deadline resets on lease_notified.
    let p1 = crate::cluster::tests::mk_test_step("prog-1", vec!["true"]);
    let p2 = crate::cluster::tests::mk_test_step("prog-2", vec!["true"]);
    let p3 = crate::cluster::tests::mk_test_step("prog-3", vec!["true"]);
    let (r1, r2, r3) = tokio::join!(
        runner.execute_step_with_context(dir.path(), &p1, &ctx),
        runner.execute_step_with_context(dir.path(), &p2, &ctx),
        runner.execute_step_with_context(dir.path(), &p3, &ctx),
    );
    assert!(r1.is_ok(), "prog-1 failed: {r1:?}");
    assert!(r2.is_ok(), "prog-2 failed: {r2:?}");
    assert!(r3.is_ok(), "prog-3 failed: {r3:?}");

    // Case 2: Single step stalled for 550ms (> 300ms) with no progress causes queued sibling
    // to fail fast with Pool B slot timeout while the running step completes cleanly.
    step_sleep_ms.store(550, Ordering::Release);
    let (rr1, rr2) = (runner.clone(), runner.clone());
    let (d1, d2) = (dir.path().to_path_buf(), dir.path().to_path_buf());
    let (c1, c2) = (ctx.clone(), ctx.clone());
    let s1 = tokio::spawn(async move {
        rr1.execute_step_with_context(
            &d1,
            &crate::cluster::tests::mk_test_step("stall-1", vec!["true"]),
            &c1,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(3), stalled_entered.notified())
        .await
        .expect("stall-1 must acquire the slot first");
    let s2_err = rr2
        .execute_step_with_context(
            &d2,
            &crate::cluster::tests::mk_test_step("stall-2", vec!["true"]),
            &c2,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        s2_err.contains("timed out waiting 300ms for Pool B slot"),
        "unexpected timeout error: {s2_err}"
    );
    assert!(s1.await.unwrap().is_ok());

    runner.release_run_lease("run-294").await;
    runner.drain_claim_cleanups(Duration::from_secs(2)).await;
    w_srv.abort();
    k8s_srv.abort();
}

#[tokio::test]
async fn issue_297_pending_claim_guard_drop_decrements_and_notifies_only_when_armed() {
    let lease = Arc::new(RunSandboxLease {
        state: std::sync::Mutex::new(RunLeaseInner {
            released: false,
            active: Vec::new(),
            pending_claims: 1,
            ..Default::default()
        }),
        notify: tokio::sync::Notify::new(),
    });

    // Case 1: armed drop decrements pending_claims and wakes a waiting task.
    let notified = lease.notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let guard = PendingClaimGuard::enter(Arc::clone(&lease));
    drop(guard);
    assert_eq!(lease.state.lock().unwrap().pending_claims, 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), notified)
            .await
            .is_ok(),
        "armed PendingClaimGuard::drop must notify waiters"
    );

    // Case 2: disarmed drop leaves pending_claims intact and does not notify.
    lease.state.lock().unwrap().pending_claims = 1;
    let notified2 = lease.notify.notified();
    tokio::pin!(notified2);
    notified2.as_mut().enable();
    let mut disarmed = PendingClaimGuard::enter(Arc::clone(&lease));
    disarmed.disarm();
    drop(disarmed);
    assert_eq!(lease.state.lock().unwrap().pending_claims, 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), notified2)
            .await
            .is_err(),
        "disarmed PendingClaimGuard::drop must not notify waiters"
    );
}

#[tokio::test]
async fn issue_304_pool_b_fairness_drain_and_progress_epoch() {
    let lease = Arc::new(RunSandboxLease::default());
    assert_eq!(lease.state.lock().unwrap().progress_epoch, 0);

    // PendingClaimGuard::drop must NOT bump progress_epoch.
    lease.state.lock().unwrap().pending_claims = 1;
    drop(PendingClaimGuard::enter(Arc::clone(&lease)));
    assert_eq!(lease.state.lock().unwrap().progress_epoch, 0);

    // LeaseSlotGuard::drop MUST bump progress_epoch when notify_on_drop is true.
    let step_counter = Arc::new(AtomicUsize::new(0));
    let slot = LeaseSlotGuard::new(
        None,
        InFlightStepGuard::enter(Arc::clone(&step_counter)),
        Arc::clone(&lease),
    );
    drop(slot);
    assert_eq!(lease.state.lock().unwrap().progress_epoch, 1);

    // Suppressed LeaseSlotGuard::drop does NOT bump progress_epoch.
    let mut slot_suppressed = LeaseSlotGuard::new(
        None,
        InFlightStepGuard::enter(step_counter),
        Arc::clone(&lease),
    );
    slot_suppressed.suppress_notify();
    drop(slot_suppressed);
    assert_eq!(lease.state.lock().unwrap().progress_epoch, 1);

    // should_drain_surplus_claim requires other_non_draining > 0, in_flight > 1, waiters > 0.
    assert!(should_drain_surplus_claim(1, 2, 1));
    assert!(!should_drain_surplus_claim(0, 2, 1));
    assert!(!should_drain_surplus_claim(1, 1, 1));
    assert!(!should_drain_surplus_claim(1, 2, 0));

    // select_claim_with_free_slot skips claims marked draining_for_yield.
    let ep = tonic::transport::Endpoint::from_static("http://127.0.0.1:1");
    let ch = ep.connect_lazy();
    let mk_claim = |name: &str, draining: bool| {
        let mut guard = SandboxClaimGuard::new(
            reqwest::Client::new(),
            format!("http://127.0.0.1:1/{name}"),
            Arc::new(K8sTokenProvider::new("t".into(), None, Duration::from_secs(60)).unwrap()),
            name.into(),
        );
        guard.disarm();
        Arc::new(ActiveRunClaim {
            claim_name: name.into(),
            sandbox_name: name.into(),
            client: pb::worker_node_service_client::WorkerNodeServiceClient::new(ch.clone()),
            dispatch_slots: Some(dispatch_slots_for_worker(2)),
            in_flight_steps: Arc::new(AtomicUsize::new(0)),
            draining_for_yield: AtomicBool::new(draining),
            evict_when_idle: AtomicBool::new(false),
            in_flight_guard: std::sync::Mutex::new(Some(ClaimsInFlightGuard::enter(Arc::new(
                AtomicU64::new(0),
            )))),
            guard: std::sync::Mutex::new(Some(guard)),
        })
    };
    let draining = mk_claim("sb-drain", true);
    let healthy = mk_claim("sb-ok", false);
    assert!(select_claim_with_free_slot(&[Arc::clone(&draining)]).is_none());
    let (picked, _) = select_claim_with_free_slot(&[draining, healthy]).unwrap();
    assert_eq!(picked.sandbox_name, "sb-ok");

    // LeaseWaiterTicketGuard::clear removes only its own ticket; Drop removes remaining ticket
    // and notifies waiters only when an entry was actually removed.
    {
        let mut inner = lease.state.lock().unwrap();
        inner.waiter_queue.push_back(LeaseWaiter::new(1, 60_000));
        inner.waiter_queue.push_back(LeaseWaiter::new(2, 60_000));
    }
    let mut g1 = LeaseWaiterTicketGuard::new(Arc::clone(&lease));
    g1.ticket = Some(1);
    let mut g2 = LeaseWaiterTicketGuard::new(Arc::clone(&lease));
    g2.ticket = Some(2);
    {
        let mut inner = lease.state.lock().unwrap();
        assert!(g1.clear(&mut inner));
        assert_eq!(
            inner
                .waiter_queue
                .iter()
                .map(|w| w.ticket)
                .collect::<Vec<_>>(),
            vec![2]
        );
    }
    drop(g1);
    let notified_drop = lease.notify.notified();
    tokio::pin!(notified_drop);
    notified_drop.as_mut().enable();
    drop(g2);
    assert!(lease.state.lock().unwrap().waiter_queue.is_empty());
    assert!(
        tokio::time::timeout(Duration::from_millis(200), notified_drop)
            .await
            .is_ok(),
        "dropping LeaseWaiterTicketGuard with active ticket must notify waiters"
    );
    let notified_absent = lease.notify.notified();
    tokio::pin!(notified_absent);
    notified_absent.as_mut().enable();
    let mut g_absent = LeaseWaiterTicketGuard::new(Arc::clone(&lease));
    g_absent.ticket = Some(999);
    drop(g_absent);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), notified_absent)
            .await
            .is_err(),
        "dropping LeaseWaiterTicketGuard with absent ticket must not notify waiters"
    );

    // ActiveLongStepGuard tracks only explicit long-running steps and removes only its own entry.
    let base = Instant::now();
    let short_guard = ActiveLongStepGuard::enter(
        Arc::clone(&lease),
        60_000,
        Duration::from_millis(300),
        base + Duration::from_secs(10),
    );
    assert!(
        lease
            .state
            .lock()
            .unwrap()
            .soonest_active_long_step_deadline()
            .is_none()
    );
    drop(short_guard);
    let dl_later = base + Duration::from_secs(120);
    let dl_sooner = base + Duration::from_secs(45);
    let lg_later = ActiveLongStepGuard::enter(
        Arc::clone(&lease),
        120_000,
        Duration::from_millis(300),
        dl_later,
    );
    let lg_sooner = ActiveLongStepGuard::enter(
        Arc::clone(&lease),
        120_000,
        Duration::from_millis(300),
        dl_sooner,
    );
    assert_eq!(
        lease
            .state
            .lock()
            .unwrap()
            .soonest_active_long_step_deadline(),
        Some(dl_sooner)
    );
    drop(lg_sooner);
    assert_eq!(
        lease
            .state
            .lock()
            .unwrap()
            .soonest_active_long_step_deadline(),
        Some(dl_later)
    );
    drop(lg_later);
    assert!(
        lease
            .state
            .lock()
            .unwrap()
            .soonest_active_long_step_deadline()
            .is_none()
    );

    // push_cleanup_task_pruned drops finished handles while retaining pending and new ones.
    let finished = tokio::spawn(async {});
    while !finished.is_finished() {
        tokio::task::yield_now().await;
    }
    let pending = tokio::spawn(std::future::pending::<()>());
    let new_task = tokio::spawn(std::future::pending::<()>());
    let mut list = vec![finished, pending];
    push_cleanup_task_pruned(&mut list, new_task);
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|h| !h.is_finished()));
    for h in list {
        h.abort();
        let _ = h.await;
    }

    // update_surplus_claim_drain_state covers all 4 drain/undrain transitions.
    let c1 = mk_claim("sb-c1", false);
    let c2 = mk_claim("sb-c2", false);
    update_surplus_claim_drain_state(&[Arc::clone(&c1), Arc::clone(&c2)], &c1, 2, 1);
    assert!(c1.draining_for_yield.load(Ordering::Acquire));

    c1.draining_for_yield.store(false, Ordering::Release);
    c2.draining_for_yield.store(true, Ordering::Release);
    update_surplus_claim_drain_state(&[Arc::clone(&c1), Arc::clone(&c2)], &c1, 2, 1);
    assert!(!c1.draining_for_yield.load(Ordering::Acquire));

    c1.draining_for_yield.store(true, Ordering::Release);
    update_surplus_claim_drain_state(&[Arc::clone(&c1)], &c1, 2, 0);
    assert!(!c1.draining_for_yield.load(Ordering::Acquire));

    c1.draining_for_yield.store(true, Ordering::Release);
    update_surplus_claim_drain_state(&[Arc::clone(&c1)], &c1, 2, 1);
    assert!(c1.draining_for_yield.load(Ordering::Acquire));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue_451_pool_b_concurrency_gate_no_ping_pong_livelock() {
    use crate::cluster::tests::mk_test_step;
    use axum::http::StatusCode;
    use tokio::sync::Notify;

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
            if self.try_calls.fetch_add(1, Ordering::SeqCst) == 0 {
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

    struct TwoSlotWorker;
    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for TwoSlotWorker {
        async fn ping(
            &self,
            _req: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "w-451-b".into(),
                backend: "local_isolated".into(),
                kernel_release: "6.12-kata".into(),
                ready: true,
                max_slots: 2,
            }))
        }
        async fn execute_remote_step(
            &self,
            _req: Request<pb::ExecuteRemoteStepRequest>,
        ) -> Result<Response<pb::ExecuteRemoteStepResponse>, Status> {
            Ok(Response::new(pb::ExecuteRemoteStepResponse {
                exit_code: 0,
                runner_backend: "mock_kata_451".into(),
                worker_id: "w-451-b".into(),
                ..Default::default()
            }))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(tmp.path()).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));
    let w_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let w_port = w_l.local_addr().unwrap().port();
    let w_srv = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(
                pb::worker_node_service_server::WorkerNodeServiceServer::new(TwoSlotWorker),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_l))
            .await;
    });
    let k8s_app = Router::new()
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
                        "sandbox": { "name": "sb-451-b", "podIPs": ["127.0.0.1"] }
                    }
                }))
            })
            .delete(|| async { StatusCode::OK }),
        );
    let k8s_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
        .with_claim_queue_timeout(Duration::from_millis(600)),
    );

    // Seed an active 2-slot claim for run-451-b by running one step without a gate.
    let seed_ctx = StepDispatchContext {
        run_id: Some("run-451-b".into()),
        repo_id: "org/b".into(),
        risk_level: "HIGH".into(),
        ..Default::default()
    };
    runner
        .execute_step_with_context(dir.path(), &mk_test_step("seed", vec!["true"]), &seed_ctx)
        .await
        .unwrap();
    let lease = runner
        .run_leases
        .lock()
        .await
        .get("run-451-b")
        .cloned()
        .expect("seeded run lease");
    let claim_arc = lease.state.lock().unwrap().active[0].clone();
    // Occupy 1 of the 2 slots so 1 slot remains free while waiter_queue holds a higher-priority ticket.
    let holder_permit = claim_arc
        .dispatch_slots
        .as_ref()
        .unwrap()
        .clone()
        .try_acquire_owned()
        .unwrap();
    claim_arc.in_flight_steps.fetch_add(1, Ordering::AcqRel);

    let try_calls = Arc::new(AtomicUsize::new(0));
    let acquire_calls = Arc::new(AtomicUsize::new(0));
    let entered_acquire = Arc::new(Notify::new());
    let release_acquire = Arc::new(Notify::new());
    let avail_on_drop = Arc::new(AtomicUsize::new(99));
    let inflight_on_drop = Arc::new(AtomicUsize::new(99));
    let claim_chk = Arc::clone(&claim_arc);
    let av_chk = Arc::clone(&avail_on_drop);
    let inf_chk = Arc::clone(&inflight_on_drop);
    let gate = Arc::new(ScriptedGate {
        try_calls: Arc::clone(&try_calls),
        acquire_calls: Arc::clone(&acquire_calls),
        entered_acquire: Arc::clone(&entered_acquire),
        release_acquire: Arc::clone(&release_acquire),
        on_permit_drop: Arc::new(move || {
            let av = claim_chk
                .dispatch_slots
                .as_ref()
                .map(|s| s.available_permits())
                .unwrap_or(99);
            av_chk.store(av, Ordering::SeqCst);
            inf_chk.store(
                claim_chk.in_flight_steps.load(Ordering::Acquire),
                Ordering::SeqCst,
            );
        }),
    });

    let ctx_a = StepDispatchContext {
        run_id: Some("run-451-b".into()),
        repo_id: "org/b".into(),
        risk_level: "HIGH".into(),
        concurrency_gate: Some(sumex_runner::StepConcurrencyGateHandle::new(gate)),
        ..Default::default()
    };
    let runner_a = Arc::clone(&runner);
    let ws_a = dir.path().to_path_buf();
    let a_task = tokio::spawn(async move {
        runner_a
            .execute_step_with_context(&ws_a, &mk_test_step("step-b-451", vec!["true"]), &ctx_a)
            .await
    });

    tokio::time::timeout(Duration::from_secs(2), entered_acquire.notified())
        .await
        .expect("Pool B step A must enter gate.acquire()");
    // Inject a higher-priority waiter ticket into waiter_queue while 1 slot is free.
    lease
        .state
        .lock()
        .unwrap()
        .waiter_queue
        .push_back(LeaseWaiter::with_priority(999, 1000, 0));
    release_acquire.notify_waiters();

    let a_res = tokio::time::timeout(Duration::from_secs(2), a_task)
        .await
        .expect("Pool B step A must not livelock behind waiter_queue")
        .unwrap();
    assert!(a_res.is_ok(), "Pool B step A failed: {a_res:?}");
    assert_eq!(acquire_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        avail_on_drop.load(Ordering::SeqCst),
        1,
        "slot_guard must be dropped BEFORE held_concurrency_permit (1 slot free while holder holds 1)"
    );
    assert_eq!(
        inflight_on_drop.load(Ordering::SeqCst),
        1,
        "in_flight_steps must already be decremented BEFORE held_concurrency_permit drops"
    );

    lease.state.lock().unwrap().waiter_queue.clear();
    claim_arc.in_flight_steps.fetch_sub(1, Ordering::AcqRel);
    drop(holder_permit);
    runner.release_run_lease("run-451-b").await;
    runner.drain_claim_cleanups(Duration::from_secs(2)).await;
    w_srv.abort();
    k8s_srv.abort();
}
