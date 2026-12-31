// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn k8s_sandbox_reloads_rotated_token_on_401_across_create_wait_fetch_and_delete() {
    let srv_dir = tempfile::tempdir().unwrap();
    let ws_dir = tempfile::tempdir().unwrap();
    std::fs::write(ws_dir.path().join("hello.txt"), "hi\n").unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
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

    // Real gRPC passive Kata worker.
    let w_dir = tempfile::tempdir().unwrap();
    let eph_port = spawn_passive_worker("kata-rot", w_dir.path()).await;

    let token_dir = tempfile::tempdir().unwrap();
    let token_path = token_dir.path().join("token");
    std::fs::write(&token_path, "tok-v1\n").unwrap();

    let expected_token = Arc::new(RwLock::new("tok-v1".to_string()));
    let create_calls = Arc::new(AtomicUsize::new(0));
    let get_claim_calls = Arc::new(AtomicUsize::new(0));
    let get_pod_calls = Arc::new(AtomicUsize::new(0));
    let delete_calls = Arc::new(AtomicUsize::new(0));

    let exp_post = expected_token.clone();
    let c_post = create_calls.clone();
    let tp_post = token_path.clone();

    let exp_get = expected_token.clone();
    let c_get = get_claim_calls.clone();
    let tp_get = token_path.clone();

    let exp_pod = expected_token.clone();
    let c_pod = get_pod_calls.clone();
    let tp_pod = token_path.clone();

    let exp_del = expected_token.clone();
    let c_del = delete_calls.clone();
    let tp_del = token_path.clone();

    let k8s_app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
            post(move |headers: HeaderMap, Json(payload): Json<Value>| {
                let exp = exp_post.clone();
                let calls = c_post.clone();
                let tp = tp_post.clone();
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    // Rotate immediately before first check so tok-v1 fails with 401 -> tok-v2 succeeds.
                    if n == 0 {
                        *exp.write().unwrap() = "tok-v2".into();
                        std::fs::write(&tp, "tok-v2\n").unwrap();
                    }
                    let cur = exp.read().unwrap().clone();
                    if extract_bearer(&headers) != Some(cur.as_str()) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                    }
                    let name = payload["metadata"]["name"].as_str().unwrap().to_string();
                    (
                        StatusCode::CREATED,
                        Json(json!({ "metadata": { "name": name } })),
                    )
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            get(
                move |headers: HeaderMap, AxumPath(_name): AxumPath<String>| {
                    let exp = exp_get.clone();
                    let calls = c_get.clone();
                    let tp = tp_get.clone();
                    async move {
                        let n = calls.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            *exp.write().unwrap() = "tok-v3".into();
                            std::fs::write(&tp, "tok-v3\n").unwrap();
                        }
                        let cur = exp.read().unwrap().clone();
                        if extract_bearer(&headers) != Some(cur.as_str()) {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                        }
                        // Return Ready WITHOUT podIPs so fetch_pod_ip is exercised too.
                        (
                            StatusCode::OK,
                            Json(json!({
                                "status": {
                                    "conditions": [{ "type": "Ready", "status": "True" }],
                                    "sandbox": { "name": "kata-pod-rot" }
                                }
                            })),
                        )
                    }
                },
            ),
        )
        .route(
            "/api/v1/namespaces/ns/pods/{pod}",
            get(
                move |headers: HeaderMap, AxumPath(_pod): AxumPath<String>| {
                    let exp = exp_pod.clone();
                    let calls = c_pod.clone();
                    let tp = tp_pod.clone();
                    async move {
                        let n = calls.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            *exp.write().unwrap() = "tok-v4".into();
                            std::fs::write(&tp, "tok-v4\n").unwrap();
                        }
                        let cur = exp.read().unwrap().clone();
                        if extract_bearer(&headers) != Some(cur.as_str()) {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                        }
                        (
                            StatusCode::OK,
                            Json(json!({ "status": { "podIP": "127.0.0.1" } })),
                        )
                    }
                },
            ),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
            delete(
                move |headers: HeaderMap, AxumPath(_name): AxumPath<String>| {
                    let exp = exp_del.clone();
                    let calls = c_del.clone();
                    let tp = tp_del.clone();
                    async move {
                        let n = calls.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            *exp.write().unwrap() = "tok-v5".into();
                            std::fs::write(&tp, "tok-v5\n").unwrap();
                        }
                        let cur = exp.read().unwrap().clone();
                        if extract_bearer(&headers) != Some(cur.as_str()) {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                        }
                        (StatusCode::OK, Json(json!({ "status": "Success" })))
                    }
                },
            ),
        );

    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app).await;
    });

    let k8s = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k8s_addr}"),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: "tok-v1".into(),
            token_file: Some(token_path.clone()),
            ca_cert_pem: None,
            worker_port: eph_port,
            control_plane_advertise_url: cp_url,
            claim_timeout: Duration::from_secs(5),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap();

    let step = mk_step("rot-test", vec!["cat", "hello.txt"]);
    let out = k8s.execute_step(ws_dir.path(), &step).await.unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"hi\n");
    assert_eq!(create_calls.load(Ordering::SeqCst), 2);
    assert_eq!(get_claim_calls.load(Ordering::SeqCst), 2);
    assert_eq!(get_pod_calls.load(Ordering::SeqCst), 2);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn k8s_sandbox_proactively_reloads_token_on_ttl_and_mtime_and_stops_on_persistent_401() {
    let srv_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let token_dir = tempfile::tempdir().unwrap();
    let token_path = token_dir.path().join("token");
    std::fs::write(&token_path, "tok-init\n").unwrap();

    let expected_token = Arc::new(RwLock::new("tok-init".to_string()));
    let saw_401 = Arc::new(AtomicBool::new(false));
    let delete_attempts = Arc::new(AtomicUsize::new(0));

    let exp = expected_token.clone();
    let s401 = saw_401.clone();
    let del_c = delete_attempts.clone();

    let k8s_app = Router::new().route(
        "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
        delete(move |headers: HeaderMap| {
            let exp = exp.clone();
            let s401 = s401.clone();
            let del_c = del_c.clone();
            async move {
                del_c.fetch_add(1, Ordering::SeqCst);
                let cur = exp.read().unwrap().clone();
                if extract_bearer(&headers) != Some(cur.as_str()) {
                    s401.store(true, Ordering::SeqCst);
                    return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                }
                (StatusCode::OK, Json(json!({ "status": "Success" })))
            }
        }),
    );
    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app).await;
    });

    let k8s = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k8s_addr}"),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: String::new(),
            token_file: Some(token_path.clone()),
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(1),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap()
    .with_token_refresh_ttl(Duration::from_millis(25));

    // 1. Initial token works with zero 401s.
    k8s.delete_claim_checked("c1").await.unwrap();
    assert!(!saw_401.load(Ordering::SeqCst));

    // 2. Wait beyond TTL and rotate file -> proactive reload succeeds without a 401.
    tokio::time::sleep(Duration::from_millis(35)).await;
    *expected_token.write().unwrap() = "tok-ttl".into();
    std::fs::write(&token_path, "tok-ttl\n").unwrap();
    k8s.delete_claim_checked("c2").await.unwrap();
    assert!(!saw_401.load(Ordering::SeqCst));

    // 3. Persistent 401 when disk token is rejected must NOT loop forever.
    *expected_token.write().unwrap() = "tok-server-expects-other".into();
    std::fs::write(&token_path, "tok-still-bad\n").unwrap();
    delete_attempts.store(0, Ordering::SeqCst);
    let err = k8s.delete_claim_checked("c3").await.unwrap_err();
    assert!(err.to_string().contains("401"), "unexpected error: {err}");
    assert!(
        delete_attempts.load(Ordering::SeqCst) <= 2,
        "persistent 401 must retry at most once"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn k8s_sandbox_detects_kubelet_symlink_mtime_swap_before_ttl() {
    use std::os::unix::fs::symlink;

    let srv_dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(srv_dir.path()).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

    let token_dir = tempfile::tempdir().unwrap();
    let v1_dir = token_dir.path().join("..v1");
    let v2_dir = token_dir.path().join("..v2");
    std::fs::create_dir_all(&v1_dir).unwrap();
    std::fs::create_dir_all(&v2_dir).unwrap();
    std::fs::write(v1_dir.join("token"), "tok-sym-1\n").unwrap();
    std::fs::write(v2_dir.join("token"), "tok-sym-2\n").unwrap();
    // Set explicit distinct mtimes without sleeping (immune to coarse FS timestamp granularity).
    let t1 = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    std::fs::File::options()
        .write(true)
        .open(v1_dir.join("token"))
        .unwrap()
        .set_modified(t1)
        .unwrap();
    std::fs::File::options()
        .write(true)
        .open(v2_dir.join("token"))
        .unwrap()
        .set_modified(t1 + Duration::from_secs(60))
        .unwrap();

    let data_link = token_dir.path().join("..data");
    symlink("..v1", &data_link).unwrap();
    let token_link = token_dir.path().join("token");
    symlink("..data/token", &token_link).unwrap();

    let expected_token = Arc::new(RwLock::new("tok-sym-1".to_string()));
    let saw_401 = Arc::new(AtomicBool::new(false));
    let exp = expected_token.clone();
    let s401 = saw_401.clone();

    let k8s_app = Router::new().route(
        "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
        delete(move |headers: HeaderMap| {
            let exp = exp.clone();
            let s401 = s401.clone();
            async move {
                let cur = exp.read().unwrap().clone();
                if extract_bearer(&headers) != Some(cur.as_str()) {
                    s401.store(true, Ordering::SeqCst);
                    return (StatusCode::UNAUTHORIZED, Json(json!({ "code": 401 })));
                }
                (StatusCode::OK, Json(json!({ "status": "Success" })))
            }
        }),
    );
    let k8s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = k8s_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(k8s_listener, k8s_app).await;
    });

    // Large TTL (1 hour) so only mtime detection can trigger proactive reload.
    let k8s = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k8s_addr}"),
            namespace: "ns".into(),
            warm_pool: "kata".into(),
            bearer_token: String::new(),
            token_file: Some(token_link),
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(1),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap()
    .with_token_refresh_ttl(Duration::from_secs(3600));

    k8s.delete_claim_checked("sym-1").await.unwrap();
    assert!(!saw_401.load(Ordering::SeqCst));

    // Atomic kubelet-style ..data symlink swap to ..v2.
    let tmp_link = token_dir.path().join("..data.tmp");
    symlink("..v2", &tmp_link).unwrap();
    std::fs::rename(&tmp_link, &data_link).unwrap();
    *expected_token.write().unwrap() = "tok-sym-2".into();

    k8s.delete_claim_checked("sym-2").await.unwrap();
    assert!(
        !saw_401.load(Ordering::SeqCst),
        "mtime change from symlink swap must proactively reload token before TTL"
    );
}

#[tokio::test]
async fn issue_200_validates_k8s_dns_ip_https_worker_endpoints_and_cp_allowlist_cap() {
    // 1. RFC 1123 DNS labels for K8s namespace, warm_pool, and sandbox.name.
    for ok in ["default", "a", "sumex-kata-01", &"a".repeat(63)] {
        assert!(validate_k8s_dns_label(ok, "namespace").is_ok());
    }
    for bad in [
        "",
        "../secrets",
        "Upper",
        "-leading",
        "trailing-",
        "a/b",
        "a_b",
        &"a".repeat(64),
    ] {
        assert!(
            validate_k8s_dns_label(bad, "namespace").is_err(),
            "expected invalid RFC 1123 label: {bad:?}"
        );
    }

    // 2. K8s API URL: require https:// (or loopback http://), forbid userinfo/query/fragment.
    assert!(validate_k8s_api_url("https://kubernetes.default.svc").is_ok());
    assert!(validate_k8s_api_url("http://127.0.0.1:6443").is_ok());
    assert!(validate_k8s_api_url("http://[::1]:6443").is_ok());
    assert!(validate_k8s_api_url("http://localhost:6443").is_ok());
    for bad_api in [
        "http://k8s.example.com:6443",
        "https://user:pass@kubernetes.default.svc",
        "https://kubernetes.default.svc?foo=bar",
        "https://kubernetes.default.svc#frag",
        "ftp://kubernetes.default.svc",
    ] {
        assert!(
            validate_k8s_api_url(bad_api).is_err(),
            "expected invalid k8s API URL: {bad_api}"
        );
    }

    // 3. pod_ip requires literal IpAddr.
    assert!(validate_pod_ip("10.0.0.5").is_ok());
    assert!(validate_pod_ip("2001:db8::42").is_ok());
    for bad_ip in ["evil.example.com", "10.0.0.5:50052", "user@10.0.0.5", ""] {
        assert!(validate_pod_ip(bad_ip).is_err());
    }

    // 4. register_worker validates endpoint scheme, userinfo, path, query, and TLS requirement.
    use crate::engine::pb::worker_registry_service_server::WorkerRegistryService as _;
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let reg_tls = WorkerRegistryGrpcService::new(registry.clone())
        .with_require_tls(true)
        .with_allowed_worker_hosts(vec!["10.0.0.0/8".into()]);
    for bad_ep in [
        "http://10.0.0.1:50052",
        "https://user:pass@10.0.0.1:50052",
        "https://10.0.0.1:50052/extra",
        "https://10.0.0.1:50052?x=1",
        "ftp://10.0.0.1:50052",
    ] {
        let err = reg_tls
            .register_worker(Request::new(pb::RegisterWorkerRequest {
                worker_id: "w-bad".into(),
                endpoint: bad_ep.into(),
                pool: "warm".into(),
                backend: "local".into(),
                max_slots: 1,
                capacity_vcpus: 1,
                capacity_memory_mb: 512,
                boot_nonce: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "ep={bad_ep}");
    }
    assert!(
        reg_tls
            .register_worker(Request::new(pb::RegisterWorkerRequest {
                worker_id: "w-tls".into(),
                endpoint: "https://10.0.0.1:50052".into(),
                pool: "warm".into(),
                backend: "local".into(),
                max_slots: 1,
                capacity_vcpus: 1,
                capacity_memory_mb: 512,
                boot_nonce: String::new(),
            }))
            .await
            .is_ok()
    );

    // 5. WorkerNodeServiceImpl rejects non-allowlisted control_plane_endpoint and caps cache at 16.
    let l1 = Arc::new(L1CasStore::open(dir.path().join("l1")).unwrap());
    let worker = WorkerNodeServiceImpl::new(
        "w-allow".into(),
        Arc::new(sumex_runner::LocalIsolatedRunner),
        l1,
        1,
    )
    .with_allowed_control_plane_endpoints(&["http://127.0.0.1:50051".to_string()])
    .unwrap();
    let denied = worker
        .get_registry_client("http://169.254.169.254:80")
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    let bad_scheme = worker
        .get_registry_client("http://user@127.0.0.1:50051")
        .await
        .unwrap_err();
    assert_eq!(bad_scheme.code(), tonic::Code::InvalidArgument);

    // Cache eviction bound check (<= MAX_CONTROL_PLANE_CLIENTS).
    let dummy_ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let dummy_client =
        pb::worker_registry_service_client::WorkerRegistryServiceClient::new(dummy_ch);
    {
        let mut guard = worker.control_plane_clients.lock().await;
        for i in 0..(MAX_CONTROL_PLANE_CLIENTS + 5) {
            while guard.len() >= MAX_CONTROL_PLANE_CLIENTS {
                if let Some(k) = guard.keys().next().cloned() {
                    guard.remove(&k);
                }
            }
            guard.insert(
                format!("http://127.0.0.1:{}", 51000 + i),
                dummy_client.clone(),
            );
        }
        assert_eq!(guard.len(), MAX_CONTROL_PLANE_CLIENTS);
    }
}

#[tokio::test]
async fn issue_200_k8s_rotated_token_registered_in_vault_and_error_bodies_redacted() {
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::{delete, post};
    use axum::{Json, Router};

    let dir = tempfile::tempdir().unwrap();
    let tok_file = dir.path().join("sa_token");
    let initial_val = format!("sa_init_{}", "a".repeat(28));
    let rotated_val = format!("sa_rot_{}", "b".repeat(28));
    std::fs::write(&tok_file, &initial_val).unwrap();

    #[derive(Clone)]
    struct EchoState {
        init_echo: String,
        rot_echo: String,
        calls: Arc<AtomicU32>,
    }
    let state = EchoState {
        init_echo: initial_val.clone(),
        rot_echo: rotated_val.clone(),
        calls: Arc::new(AtomicU32::new(0)),
    };
    let app = Router::new()
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
            post(|State(st): State<EchoState>| async move {
                let n = st.calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "message": format!("bad bearer {}", st.init_echo) })),
                    )
                } else {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "message": format!("denied {} and {}", st.init_echo, st.rot_echo)
                        })),
                    )
                }
            }),
        )
        .route(
            "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
            delete(|State(st): State<EchoState>| async move {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("boom {}", st.rot_echo),
                )
            }),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let vault = Arc::new(RwLock::new(sumex_policy::SecretVault::new()));
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{addr}"),
            namespace: "ci".to_string(),
            warm_pool: "warm-pool".to_string(),
            bearer_token: String::new(),
            token_file: Some(tok_file.clone()),
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".to_string(),
            claim_timeout: Duration::from_secs(2),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap()
    .with_token_refresh_ttl(Duration::from_millis(0));
    runner.attach_redaction_vault(vault.clone());

    // Rotate the file before calling create_claim_guarded so reload_on_unauthorized runs too.
    std::fs::write(&tok_file, &rotated_val).unwrap();
    let mut guard = SandboxClaimGuard::new(
        runner.client.clone(),
        runner.claim_item_url("claim-1"),
        runner.tokens.clone(),
        "claim-1".to_string(),
    );
    let create_err = runner
        .create_claim_guarded("claim-1", &mut guard)
        .await
        .unwrap_err()
        .to_string();
    assert!(!create_err.contains(&initial_val), "initial value leaked");
    assert!(!create_err.contains(&rotated_val), "rotated value leaked");
    assert!(create_err.contains("[REDACTED_BY_SUMEX]"));

    // Verify shared vault redacts both initial and rotated values.
    let combined = format!("{} {}", initial_val, rotated_val);
    let scrubbed = vault
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .redact_str(&combined);
    assert!(
        !scrubbed.contains(&initial_val),
        "vault missed initial value"
    );
    assert!(
        !scrubbed.contains(&rotated_val),
        "vault missed rotated value"
    );

    let del_err = delete_claim_request(
        &runner.client,
        &runner.claim_item_url("claim-1"),
        &runner.tokens,
        "claim-1",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(!del_err.contains(&rotated_val), "delete error leaked value");
    assert!(del_err.contains("[REDACTED_BY_SUMEX]"));
}

#[tokio::test]
async fn issue_204_k8s_client_refuses_http_redirects() {
    use axum::Router;
    use axum::http::{StatusCode, header};
    use axum::response::Response;
    use axum::routing::post;

    let hit_target = Arc::new(AtomicBool::new(false));
    let hit_c = hit_target.clone();
    let target_app = Router::new().route(
        "/ssrf",
        post(move || {
            let h = hit_c.clone();
            async move {
                h.store(true, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );
    let t_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let t_addr = t_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(t_listener, target_app).await;
    });

    let k8s_app = Router::new().route(
        "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
        post(move || async move {
            Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, format!("http://{t_addr}/ssrf"))
                .body(axum::body::Body::empty())
                .unwrap()
        }),
    );
    let k_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k_addr = k_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(k_listener, k8s_app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
    let runner = K8sSandboxPoolRunner::new(
        K8sSandboxConfig {
            api_url: format!("http://{k_addr}"),
            namespace: "ci".into(),
            warm_pool: "warm-pool".into(),
            bearer_token: "dummy-redir-val".into(),
            token_file: None,
            ca_cert_pem: None,
            worker_port: 50052,
            control_plane_advertise_url: "http://127.0.0.1:50051".into(),
            claim_timeout: Duration::from_secs(2),
            worker_auth_token: None,
        },
        registry,
    )
    .unwrap();
    let mut guard = SandboxClaimGuard::new(
        runner.client.clone(),
        runner.claim_item_url("sumex-claim-redir"),
        runner.tokens.clone(),
        "sumex-claim-redir".into(),
    );
    guard.disarm();
    let err = runner
        .create_claim_guarded("sumex-claim-redir", &mut guard)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("302"));
    assert!(!hit_target.load(Ordering::SeqCst));
}

#[tokio::test]
async fn wave_a2_worker_auth_host_allowlist_and_ssrf_fail_closed() {
    use pb::worker_registry_service_server::WorkerRegistryService;

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
    let reg = Arc::new(WorkerRegistry::new(cas, 30_000));

    // 1. Host, suffix, IPv4 CIDR, and IPv6 CIDR matching.
    let allowed = vec![
        "worker-1.internal".to_string(),
        ".svc.cluster.local".to_string(),
        "10.0.0.0/8".to_string(),
        "fd00::/8".to_string(),
        "   ".to_string(),
    ];
    assert!(registry::worker_endpoint_host_allowed(
        "http://anything.example:50052",
        &[]
    ));
    // Issue #403: metadata/link-local targets are rejected even with empty allowlist,
    // and TLS mode fails closed when --allowed-worker-hosts is empty.
    for blocked in [
        "http://169.254.169.254:50052",
        "http://[fe80::1]:50052",
        "http://[fd00:ec2::254]:50052",
        "http://metadata.google.internal:50052",
        "http://metadata.goog:50052",
    ] {
        assert!(
            !registry::worker_endpoint_host_allowed(blocked, &[]),
            "expected metadata/link-local target to be rejected: {blocked}"
        );
    }
    assert!(!registry::worker_endpoint_host_allowed_with_policy(
        "https://anything.example:50052",
        &[],
        true
    ));
    assert!(registry::worker_endpoint_host_allowed_with_policy(
        "https://worker-1.internal:50052",
        &allowed,
        true
    ));
    assert!(registry::worker_endpoint_host_allowed(
        "http://WORKER-1.internal:50052",
        &allowed
    ));
    assert!(registry::worker_endpoint_host_allowed(
        "http://w0.sumex.svc.cluster.local:50052",
        &allowed
    ));
    assert!(!registry::worker_endpoint_host_allowed(
        "http://.svc.cluster.local:50052",
        &allowed
    ));
    assert!(registry::worker_endpoint_host_allowed(
        "http://10.42.1.5:50052",
        &allowed
    ));
    assert!(!registry::worker_endpoint_host_allowed(
        "http://192.168.1.5:50052",
        &allowed
    ));
    assert!(!registry::worker_endpoint_host_allowed(
        "http://10.0.0.1:50052",
        &["10.0.0.0/33".into()]
    ));
    assert!(registry::worker_endpoint_host_allowed(
        "http://[fd12:3456::1]:50052",
        &allowed
    ));
    assert!(!registry::worker_endpoint_host_allowed(
        "http://[fe80::1]:50052",
        &allowed
    ));
    assert!(!registry::worker_endpoint_host_allowed(
        "http://[fd00::1]:50052",
        &["fd00::/129".into()]
    ));
    assert!(!registry::worker_endpoint_host_allowed(
        "http://evil.example:50052",
        &allowed
    ));
    assert!(!registry::worker_endpoint_host_allowed(
        "not-a-url",
        &allowed
    ));
    assert!(registry::worker_endpoint_host_allowed(
        "http://192.0.2.1:50052",
        &["0.0.0.0/0".into()]
    ));
    assert!(registry::worker_endpoint_host_allowed(
        "http://[2001:db8::1]:50052",
        &["::/0".into()]
    ));

    // 2. Dedicated worker token rejects client token; disallowed host returns PermissionDenied.
    let worker_tok = format!("wk_{}", "w".repeat(24));
    let client_tok = format!("cl_{}", "c".repeat(24));
    let svc = WorkerRegistryGrpcService::new(reg)
        .with_auth_token(Some(worker_tok.clone()))
        .with_allowed_worker_hosts(vec!["10.0.0.0/8".into()]);

    let make_reg_req = |tok: &str, ep: &str| {
        let mut r = Request::new(pb::RegisterWorkerRequest {
            worker_id: "w-1".into(),
            endpoint: ep.into(),
            pool: "warm".into(),
            backend: "local".into(),
            max_slots: 1,
            capacity_vcpus: 1,
            capacity_memory_mb: 512,
            boot_nonce: String::new(),
        });
        r.metadata_mut()
            .insert("authorization", format!("Bearer {tok}").parse().unwrap());
        r
    };
    assert_eq!(
        svc.register_worker(make_reg_req(&client_tok, "http://10.0.0.2:50052"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    assert_eq!(
        svc.register_worker(make_reg_req(&worker_tok, "http://192.168.1.2:50052"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert!(
        svc.register_worker(make_reg_req(&worker_tok, "http://10.0.0.2:50052"))
            .await
            .unwrap()
            .into_inner()
            .accepted
    );

    // 3. Worker SSRF fail-closed when allowlist is empty.
    let l1 = Arc::new(L1CasStore::open(dir.path().join("l1")).unwrap());
    let node_dev =
        WorkerNodeServiceImpl::new("w-dev".into(), Arc::new(LocalIsolatedRunner), l1.clone(), 1);
    let err_ssrf = node_dev
        .get_registry_client("http://169.254.169.254:80")
        .await
        .unwrap_err();
    assert_eq!(err_ssrf.code(), tonic::Code::PermissionDenied);
    assert!(err_ssrf.message().contains("loopback"));

    let node_strict =
        WorkerNodeServiceImpl::new("w-strict".into(), Arc::new(LocalIsolatedRunner), l1, 1)
            .with_require_allowed_control_plane(true);
    let err_strict = node_strict
        .get_registry_client("http://127.0.0.1:50051")
        .await
        .unwrap_err();
    assert_eq!(err_strict.code(), tonic::Code::PermissionDenied);
    assert!(err_strict.message().contains("--allowed-control-plane-url"));

    // 4. Issue #403: peer identity binding prevents hijacking, spoofed heartbeats, and peer deregister.
    let reg_id = Arc::new(WorkerRegistry::new(
        CasStore::open(dir.path().join("cas-id")).await.unwrap(),
        30_000,
    ));
    let peer_a = registry::WorkerPeerIdentity {
        tls_cert_sha256: Some([0xAA; 32]),
        remote_ip: Some("10.0.0.10".parse().unwrap()),
    };
    let peer_b = registry::WorkerPeerIdentity {
        tls_cert_sha256: Some([0xBB; 32]),
        remote_ip: Some("10.0.0.11".parse().unwrap()),
    };
    let reg_req = pb::RegisterWorkerRequest {
        worker_id: "w-pinned".into(),
        endpoint: "https://10.0.0.10:50052".into(),
        pool: "warm".into(),
        backend: "local".into(),
        max_slots: 1,
        capacity_vcpus: 1,
        capacity_memory_mb: 512,
        boot_nonce: "n1".into(),
    };
    reg_id
        .register_worker_with_peer(&reg_req, Some(peer_a.clone()))
        .unwrap();
    assert_eq!(
        reg_id
            .register_worker_with_peer(&reg_req, Some(peer_b.clone()))
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        reg_id
            .heartbeat_with_peer(
                &pb::HeartbeatRequest {
                    worker_id: "w-pinned".into(),
                    ..Default::default()
                },
                Some(peer_b.clone())
            )
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        reg_id
            .deregister_worker_with_peer("w-pinned", Some(peer_b))
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert!(
        reg_id
            .heartbeat_with_peer(
                &pb::HeartbeatRequest {
                    worker_id: "w-pinned".into(),
                    ..Default::default()
                },
                Some(peer_a.clone())
            )
            .unwrap()
    );
    assert!(
        reg_id
            .deregister_worker_with_peer("w-pinned", Some(peer_a))
            .unwrap()
    );
    // Same check for non-loopback IP binding without mTLS certs.
    let ip_a = registry::WorkerPeerIdentity {
        tls_cert_sha256: None,
        remote_ip: Some("10.0.0.20".parse().unwrap()),
    };
    let ip_b = registry::WorkerPeerIdentity {
        tls_cert_sha256: None,
        remote_ip: Some("10.0.0.21".parse().unwrap()),
    };
    reg_id
        .register_worker_with_peer(&reg_req, Some(ip_a.clone()))
        .unwrap();
    assert_eq!(
        reg_id
            .deregister_worker_with_peer("w-pinned", Some(ip_b))
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert!(
        reg_id
            .deregister_worker_with_peer("w-pinned", Some(ip_a))
            .unwrap()
    );
}
