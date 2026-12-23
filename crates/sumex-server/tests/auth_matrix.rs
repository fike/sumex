// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::sync::Arc;
use sumex_core::CasStore;
use sumex_policy::{AuditLog, SecretVault};
use sumex_runner::LocalIsolatedRunner;
use sumex_server::cluster::{
    L1CasStore, WorkerNodeServiceImpl, WorkerRegistry, WorkerRegistryGrpcService, with_bearer_auth,
};
use sumex_server::engine::{SumexEngine, pb};
use sumex_server::grpc::ControlPlaneService;
use sumex_server::mcp::build_http_router;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::Request;
use tonic::transport::Server;

const PUBLIC_ALLOWLIST: &[&str] = &["/healthz"];
const PROTECTED_HTTP_ROUTES: &[&str] = &[
    "/audit/verify",
    "/queue",
    "/github/status",
    "/scheduler/status",
    "/cluster/status",
    "/metrics",
    "/finops",
    "/runs/{run_id}",
    "/runs/{run_id}/events",
    "/admin/gc",
    "/admin/github/rerun",
    "/mcp",
];

fn extract_http_routes_from_router_src(src: &str) -> BTreeSet<String> {
    let Some((_, after_start)) = src.split_once("pub fn build_http_router(") else {
        panic!("build_http_router definition must exist in mcp.rs");
    };
    let Some((router_body, _)) = after_start.split_once("async fn require_bearer_middleware(")
    else {
        panic!("require_bearer_middleware must follow build_http_router");
    };

    let mut routes = BTreeSet::new();
    for segment in router_body.split(".route(\"").skip(1) {
        if let Some((route_path, _)) = segment.split_once('"') {
            routes.insert(route_path.to_string());
        }
    }
    routes
}

fn extract_proto_rpcs(proto_src: &str) -> BTreeSet<String> {
    let mut rpcs = BTreeSet::new();
    for line in proto_src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("rpc ")
            && let Some((name, _)) = rest.split_once('(')
        {
            rpcs.insert(name.trim().to_string());
        }
    }
    rpcs
}

#[test]
fn static_http_route_inventory_matches_auth_matrix() {
    let mcp_src = include_str!("../src/mcp.rs");
    let discovered = extract_http_routes_from_router_src(mcp_src);

    let mut expected = BTreeSet::new();
    for r in PUBLIC_ALLOWLIST.iter().chain(PROTECTED_HTTP_ROUTES.iter()) {
        expected.insert((*r).to_string());
    }

    assert_eq!(
        discovered, expected,
        "HTTP route inventory drifted from auth_matrix allowlist/protected lists"
    );
}

#[test]
fn static_grpc_rpc_inventory_matches_auth_matrix() {
    let cp_rpcs = extract_proto_rpcs(include_str!("../../../proto/sumex/v1/control_plane.proto"));
    let wp_rpcs = extract_proto_rpcs(include_str!("../../../proto/sumex/v1/worker_plane.proto"));

    let expected_cp: BTreeSet<String> = ["SubmitPatch", "StreamRunEvents", "GetRunStatus"]
        .into_iter()
        .map(String::from)
        .collect();
    let expected_wp: BTreeSet<String> = [
        "RegisterWorker",
        "Heartbeat",
        "DeregisterWorker",
        "FetchBlobs",
        "Ping",
        "ExecuteRemoteStep",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    assert_eq!(
        cp_rpcs, expected_cp,
        "control_plane.proto RPC inventory drifted from auth_matrix"
    );
    assert_eq!(
        wp_rpcs, expected_wp,
        "worker_plane.proto RPC inventory drifted from auth_matrix"
    );
}

#[tokio::test]
async fn http_sse_mcp_default_deny_auth_matrix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("data"))
        .await
        .expect("open cas");
    let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).expect("open audit");
    let token = "matrix_secret_token";
    let engine = Arc::new(SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        Some(token.to_string()),
        audit,
        None,
        SecretVault::new(),
    ));

    let app = build_http_router(engine, None, None);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http listener");
    let addr = listener.local_addr().expect("http addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base_url = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("reqwest client");

    // Public allowlist route works unauthenticated.
    let health_resp = client
        .get(format!("{base_url}/healthz"))
        .send()
        .await
        .expect("GET /healthz");
    assert_eq!(health_resp.status(), reqwest::StatusCode::OK);

    // Every protected route must fail closed (401) across missing/empty/basic/wrong auth.
    let protected_cases: &[(&str, &str, reqwest::StatusCode)] = &[
        ("GET", "/audit/verify", reqwest::StatusCode::OK),
        ("GET", "/queue", reqwest::StatusCode::OK),
        ("GET", "/github/status", reqwest::StatusCode::OK),
        ("GET", "/scheduler/status", reqwest::StatusCode::OK),
        ("GET", "/cluster/status", reqwest::StatusCode::OK),
        ("GET", "/metrics", reqwest::StatusCode::OK),
        ("GET", "/finops", reqwest::StatusCode::OK),
        ("GET", "/runs/run_missing", reqwest::StatusCode::NOT_FOUND),
        (
            "GET",
            "/runs/run_missing/events",
            reqwest::StatusCode::NOT_FOUND,
        ),
        ("POST", "/admin/gc", reqwest::StatusCode::OK),
        (
            "POST",
            "/admin/github/rerun",
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
        ),
        ("POST", "/mcp", reqwest::StatusCode::OK),
        ("GET", "/mcp", reqwest::StatusCode::OK),
    ];

    let invalid_headers: &[(&str, Option<&str>)] = &[
        ("missing", None),
        ("empty_bearer", Some("Bearer ")),
        ("basic_scheme", Some("Basic dXNlcjpwYXNz")),
        ("wrong_token", Some("Bearer wrong_token")),
    ];

    for (method, path, expected_auth_status) in protected_cases {
        for (mode, auth_header) in invalid_headers {
            let mut req = match *method {
                "GET" => client.get(format!("{base_url}{path}")),
                "POST" => client.post(format!("{base_url}{path}")),
                other => panic!("unexpected HTTP method {other}"),
            };
            if let Some(h) = auth_header {
                req = req.header("authorization", *h);
            }
            if *method == "POST" && *path == "/mcp" {
                req = req.json(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "ping"
                }));
            }
            if *method == "POST" && *path == "/admin/github/rerun" {
                req = req.json(&serde_json::json!({
                    "repo": "acme/demo",
                    "pr_number": 1
                }));
            }
            let resp = req
                .send()
                .await
                .unwrap_or_else(|e| panic!("{method} {path} ({mode}) failed: {e}"));
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "expected 401 for unauthenticated {method} {path} ({mode})"
            );
        }

        let mut ok_req = match *method {
            "GET" => client.get(format!("{base_url}{path}")),
            "POST" => client.post(format!("{base_url}{path}")),
            other => panic!("unexpected HTTP method {other}"),
        }
        .header("authorization", format!("Bearer {token}"));
        if *method == "POST" && *path == "/mcp" {
            ok_req = ok_req.json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "ping"
            }));
        }
        if *method == "POST" && *path == "/admin/github/rerun" {
            ok_req = ok_req.json(&serde_json::json!({
                "repo": "acme/demo",
                "pr_number": 1
            }));
        }
        if *method == "GET" && *path == "/mcp" {
            ok_req = ok_req.header("accept", "text/event-stream");
        }
        let ok_resp = ok_req
            .send()
            .await
            .unwrap_or_else(|e| panic!("authenticated {method} {path} failed: {e}"));
        assert_eq!(
            ok_resp.status(),
            *expected_auth_status,
            "unexpected authenticated status for {method} {path}"
        );
    }

    // DNS-rebinding Host and cross-origin Origin must be rejected (403) on ALL protected routes
    // even when presenting a valid bearer token.
    for (method, path, _) in protected_cases {
        for (hdr_name, hdr_val) in [
            ("host", "evil.example"),
            ("origin", "https://evil.example"),
            ("origin", "http://127.0.0.1:3000"),
        ] {
            let mut req = match *method {
                "GET" => client.get(format!("{base_url}{path}")),
                "POST" => client.post(format!("{base_url}{path}")),
                other => panic!("unexpected HTTP method {other}"),
            }
            .header("authorization", format!("Bearer {token}"))
            .header(hdr_name, hdr_val);
            if *method == "POST" && *path == "/mcp" {
                req = req.json(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "ping"
                }));
            }
            if *method == "POST" && *path == "/admin/github/rerun" {
                req = req.json(&serde_json::json!({
                    "repo": "acme/demo",
                    "pr_number": 1
                }));
            }
            if *method == "GET" && *path == "/mcp" {
                req = req.header("accept", "text/event-stream");
            }
            let resp = req
                .send()
                .await
                .unwrap_or_else(|e| panic!("{method} {path} ({hdr_name}: {hdr_val}) failed: {e}"));
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::FORBIDDEN,
                "expected 403 for {method} {path} with {hdr_name}: {hdr_val}"
            );
        }
    }
}

fn attach_auth_mode<T>(mut req: Request<T>, mode: Option<&str>) -> Request<T> {
    if let Some(val) = mode
        && let Ok(meta) = tonic::metadata::MetadataValue::try_from(val)
    {
        req.metadata_mut().insert("authorization", meta);
    }
    req
}

async fn assert_unauthenticated<F, Fut, Resp>(rpc_name: &str, call: F)
where
    F: Fn(Option<&'static str>) -> Fut,
    Fut: std::future::Future<Output = Result<tonic::Response<Resp>, tonic::Status>>,
{
    for (label, hdr) in [
        ("missing", None),
        ("empty_bearer", Some("Bearer ")),
        ("wrong_token", Some("Bearer wrong_grpc_token")),
    ] {
        let status = match call(hdr).await {
            Ok(_) => panic!("{rpc_name} unexpectedly succeeded under auth mode '{label}'"),
            Err(status) => status,
        };
        assert_eq!(
            status.code(),
            tonic::Code::Unauthenticated,
            "{rpc_name} under '{label}' must fail closed with Unauthenticated, got {status:?}"
        );
    }
}

#[tokio::test]
async fn grpc_services_default_deny_auth_matrix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("cp_data"))
        .await
        .expect("open cas");
    let audit = AuditLog::open(dir.path().join("cp_data/audit.jsonl")).expect("open audit");
    let grpc_token = "grpc_matrix_secret";

    let registry = Arc::new(WorkerRegistry::new(cas.clone(), 30_000));
    let mut engine_val = SumexEngine::new(
        cas,
        Arc::new(LocalIsolatedRunner),
        None,
        Some(grpc_token.to_string()),
        audit,
        None,
        SecretVault::new(),
    );
    engine_val.worker_registry = Some(registry.clone());
    let engine = Arc::new(engine_val);

    let l1_cas = Arc::new(L1CasStore::open(dir.path().join("worker_l1")).expect("open l1 cas"));
    let cp_svc = ControlPlaneService::new(engine);
    let reg_svc =
        WorkerRegistryGrpcService::new(registry).with_auth_token(Some(grpc_token.to_string()));
    let worker_svc = WorkerNodeServiceImpl::new(
        "matrix-worker".to_string(),
        Arc::new(LocalIsolatedRunner),
        l1_cas,
        1,
    )
    .with_auth_token(Some(grpc_token.to_string()));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind grpc listener");
    let addr = listener.local_addr().expect("grpc addr");
    tokio::spawn(async move {
        let incoming = TcpListenerStream::new(listener);
        let _ = Server::builder()
            .add_service(pb::control_plane_server::ControlPlaneServer::new(cp_svc))
            .add_service(
                pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
            )
            .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::new(worker_svc))
            .serve_with_incoming(incoming)
            .await;
    });

    let endpoint = format!("http://{addr}");
    let mut cp_client = pb::control_plane_client::ControlPlaneClient::connect(endpoint.clone())
        .await
        .expect("connect ControlPlaneClient");
    let mut reg_client =
        pb::worker_registry_service_client::WorkerRegistryServiceClient::connect(endpoint.clone())
            .await
            .expect("connect WorkerRegistryServiceClient");
    let mut worker_client =
        pb::worker_node_service_client::WorkerNodeServiceClient::connect(endpoint)
            .await
            .expect("connect WorkerNodeServiceClient");

    let valid_auth = format!("Bearer {grpc_token}");

    // 1. ControlPlane RPCs
    assert_unauthenticated("ControlPlane::GetRunStatus", |hdr| {
        let mut c = cp_client.clone();
        async move {
            c.get_run_status(attach_auth_mode(
                Request::new(pb::GetRunStatusRequest {
                    run_id: "missing_run".into(),
                }),
                hdr,
            ))
            .await
        }
    })
    .await;
    let cp_status_ok = cp_client
        .get_run_status(
            with_bearer_auth(
                pb::GetRunStatusRequest {
                    run_id: "missing_run".into(),
                },
                Some(grpc_token),
            )
            .expect("bearer req"),
        )
        .await;
    assert_ne!(
        cp_status_ok.expect_err("missing run -> NotFound").code(),
        tonic::Code::Unauthenticated
    );

    assert_unauthenticated("ControlPlane::SubmitPatch", |hdr| {
        let mut c = cp_client.clone();
        async move {
            c.submit_patch(attach_auth_mode(
                Request::new(pb::SubmitPatchRequest {
                    repo_id: "mem".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor: None,
                    target_steps: vec![],
                    stage: "pre_pr".into(),
                    speculative_queue: false,
                    wait_for_completion: false,
                }),
                hdr,
            ))
            .await
        }
    })
    .await;
    let cp_submit_err = cp_client
        .submit_patch(
            with_bearer_auth(
                pb::SubmitPatchRequest {
                    repo_id: "mem".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![],
                    actor: None,
                    target_steps: vec![],
                    stage: "pre_pr".into(),
                    speculative_queue: false,
                    wait_for_completion: false,
                },
                Some(grpc_token),
            )
            .expect("bearer req"),
        )
        .await;
    if let Err(st) = cp_submit_err {
        assert_ne!(st.code(), tonic::Code::Unauthenticated);
    }

    assert_unauthenticated("ControlPlane::StreamRunEvents", |hdr| {
        let mut c = cp_client.clone();
        async move {
            c.stream_run_events(attach_auth_mode(
                Request::new(pb::StreamRunEventsRequest {
                    run_id: "missing_run".into(),
                    include_raw_logs: false,
                }),
                hdr,
            ))
            .await
        }
    })
    .await;
    let cp_stream_err = cp_client
        .stream_run_events(attach_auth_mode(
            Request::new(pb::StreamRunEventsRequest {
                run_id: "missing_run".into(),
                include_raw_logs: false,
            }),
            Some(&valid_auth),
        ))
        .await;
    assert_ne!(
        cp_stream_err.expect_err("missing run stream").code(),
        tonic::Code::Unauthenticated
    );

    // 2. WorkerRegistryService RPCs
    assert_unauthenticated("WorkerRegistryService::RegisterWorker", |hdr| {
        let mut c = reg_client.clone();
        async move {
            c.register_worker(attach_auth_mode(
                Request::new(pb::RegisterWorkerRequest {
                    worker_id: "w1".into(),
                    endpoint: "http://127.0.0.1:50052".into(),
                    pool: "warm".into(),
                    backend: "local".into(),
                    max_slots: 1,
                    capacity_vcpus: 2,
                    capacity_memory_mb: 512,
                    boot_nonce: String::new(),
                }),
                hdr,
            ))
            .await
        }
    })
    .await;
    let reg_ok = reg_client
        .register_worker(
            with_bearer_auth(
                pb::RegisterWorkerRequest {
                    worker_id: "w1".into(),
                    endpoint: "http://127.0.0.1:50052".into(),
                    pool: "warm".into(),
                    backend: "local".into(),
                    max_slots: 1,
                    capacity_vcpus: 2,
                    capacity_memory_mb: 512,
                    boot_nonce: String::new(),
                },
                Some(grpc_token),
            )
            .expect("bearer req"),
        )
        .await
        .expect("authenticated register_worker")
        .into_inner();
    assert!(reg_ok.accepted);

    assert_unauthenticated("WorkerRegistryService::Heartbeat", |hdr| {
        let mut c = reg_client.clone();
        async move {
            c.heartbeat(attach_auth_mode(
                Request::new(pb::HeartbeatRequest {
                    worker_id: "w1".into(),
                    active_slots: 0,
                    l1_cached_blobs: 0,
                    pressure: None,
                }),
                hdr,
            ))
            .await
        }
    })
    .await;
    let hb_ok = reg_client
        .heartbeat(
            with_bearer_auth(
                pb::HeartbeatRequest {
                    worker_id: "w1".into(),
                    active_slots: 0,
                    l1_cached_blobs: 0,
                    pressure: None,
                },
                Some(grpc_token),
            )
            .expect("bearer req"),
        )
        .await
        .expect("authenticated heartbeat")
        .into_inner();
    assert!(hb_ok.ok);

    assert_unauthenticated("WorkerRegistryService::FetchBlobs", |hdr| {
        let mut c = reg_client.clone();
        async move {
            c.fetch_blobs(attach_auth_mode(
                Request::new(pb::FetchBlobsRequest {
                    workspace_token: "ws_missing".into(),
                    sha256_digests: vec![],
                }),
                hdr,
            ))
            .await
        }
    })
    .await;
    let fetch_res = reg_client
        .fetch_blobs(
            with_bearer_auth(
                pb::FetchBlobsRequest {
                    workspace_token: "ws_missing".into(),
                    sha256_digests: vec![],
                },
                Some(grpc_token),
            )
            .expect("bearer req"),
        )
        .await;
    assert_ne!(
        fetch_res.expect_err("unknown workspace token").code(),
        tonic::Code::Unauthenticated
    );

    assert_unauthenticated("WorkerRegistryService::DeregisterWorker", |hdr| {
        let mut c = reg_client.clone();
        async move {
            c.deregister_worker(attach_auth_mode(
                Request::new(pb::DeregisterWorkerRequest {
                    worker_id: "w1".into(),
                }),
                hdr,
            ))
            .await
        }
    })
    .await;
    let dereg_ok = reg_client
        .deregister_worker(
            with_bearer_auth(
                pb::DeregisterWorkerRequest {
                    worker_id: "w1".into(),
                },
                Some(grpc_token),
            )
            .expect("bearer req"),
        )
        .await
        .expect("authenticated deregister")
        .into_inner();
    assert!(dereg_ok.ok);

    // 3. WorkerNodeService RPCs
    assert_unauthenticated("WorkerNodeService::Ping", |hdr| {
        let mut c = worker_client.clone();
        async move {
            c.ping(attach_auth_mode(
                Request::new(pb::WorkerPingRequest {}),
                hdr,
            ))
            .await
        }
    })
    .await;
    let ping_ok = worker_client
        .ping(with_bearer_auth(pb::WorkerPingRequest {}, Some(grpc_token)).expect("bearer req"))
        .await
        .expect("authenticated ping")
        .into_inner();
    assert!(ping_ok.ready);

    assert_unauthenticated("WorkerNodeService::ExecuteRemoteStep", |hdr| {
        let mut c = worker_client.clone();
        async move {
            c.execute_remote_step(attach_auth_mode(
                Request::new(pb::ExecuteRemoteStepRequest {
                    run_id: "r1".into(),
                    workspace_token: "ws_1".into(),
                    control_plane_endpoint: String::new(),
                    files: vec![],
                    step_spec_json: "{}".into(),
                    ..Default::default()
                }),
                hdr,
            ))
            .await
        }
    })
    .await;
    let exec_res = worker_client
        .execute_remote_step(
            with_bearer_auth(
                pb::ExecuteRemoteStepRequest {
                    run_id: "r1".into(),
                    workspace_token: "ws_1".into(),
                    control_plane_endpoint: String::new(),
                    files: vec![],
                    step_spec_json: "{}".into(),
                    ..Default::default()
                },
                Some(grpc_token),
            )
            .expect("bearer req"),
        )
        .await;
    assert_ne!(
        exec_res.expect_err("invalid step_spec_json").code(),
        tonic::Code::Unauthenticated
    );
}

#[tokio::test]
async fn issue_165_red_empty_and_whitespace_auth_tokens_fail_closed_across_http_grpc_and_bins() {
    for bad_token in ["", "   "] {
        let dir = tempfile::tempdir().expect("tempdir");
        let cas = CasStore::open(dir.path().join("data"))
            .await
            .expect("open cas");
        let audit = AuditLog::open(dir.path().join("data/audit.jsonl")).expect("open audit");
        let registry = Arc::new(WorkerRegistry::new(cas.clone(), 30_000));
        let mut engine_val = SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            Some(bad_token.to_string()),
            audit,
            None,
            SecretVault::new(),
        );
        engine_val.worker_registry = Some(registry.clone());
        let engine = Arc::new(engine_val);

        // HTTP protected routes must reject even when sent matching empty/whitespace Bearer header.
        let app = build_http_router(engine.clone(), None, None);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let http_addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        for hdr in [None, Some("Bearer "), Some("Bearer    ")] {
            let mut req = client.get(format!("http://{http_addr}/queue"));
            if let Some(h) = hdr {
                req = req.header("authorization", h);
            }
            let resp = req.send().await.expect("send http");
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "empty/whitespace server token {bad_token:?} must fail closed on HTTP"
            );
        }

        // gRPC services must reject with Unauthenticated.
        let l1_cas = Arc::new(L1CasStore::open(dir.path().join("l1")).expect("l1"));
        let cp_svc = ControlPlaneService::new(engine);
        let reg_svc =
            WorkerRegistryGrpcService::new(registry).with_auth_token(Some(bad_token.to_string()));
        let worker_svc =
            WorkerNodeServiceImpl::new("w-empty".into(), Arc::new(LocalIsolatedRunner), l1_cas, 1)
                .with_auth_token(Some(bad_token.to_string()));

        let g_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind grpc");
        let g_addr = g_listener.local_addr().expect("grpc addr");
        tokio::spawn(async move {
            let incoming = TcpListenerStream::new(g_listener);
            let _ = Server::builder()
                .add_service(pb::control_plane_server::ControlPlaneServer::new(cp_svc))
                .add_service(
                    pb::worker_registry_service_server::WorkerRegistryServiceServer::new(reg_svc),
                )
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(worker_svc),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        let ep = format!("http://{g_addr}");
        let mut cp_c = pb::control_plane_client::ControlPlaneClient::connect(ep.clone())
            .await
            .expect("connect cp");
        let mut reg_c =
            pb::worker_registry_service_client::WorkerRegistryServiceClient::connect(ep.clone())
                .await
                .expect("connect reg");
        let mut w_c = pb::worker_node_service_client::WorkerNodeServiceClient::connect(ep)
            .await
            .expect("connect worker");

        let matching_hdr = format!("Bearer {bad_token}");
        let cp_err = cp_c
            .get_run_status(attach_auth_mode(
                Request::new(pb::GetRunStatusRequest {
                    run_id: "r1".into(),
                }),
                Some(&matching_hdr),
            ))
            .await
            .unwrap_err();
        assert_eq!(cp_err.code(), tonic::Code::Unauthenticated);

        let reg_err = reg_c
            .heartbeat(attach_auth_mode(
                Request::new(pb::HeartbeatRequest {
                    worker_id: "w1".into(),
                    active_slots: 0,
                    l1_cached_blobs: 0,
                    pressure: None,
                }),
                Some(&matching_hdr),
            ))
            .await
            .unwrap_err();
        assert_eq!(reg_err.code(), tonic::Code::Unauthenticated);

        let w_err = w_c
            .ping(attach_auth_mode(
                Request::new(pb::WorkerPingRequest {}),
                Some(&matching_hdr),
            ))
            .await
            .unwrap_err();
        assert_eq!(w_err.code(), tonic::Code::Unauthenticated);
    }

    // Binary `--version` and empty/whitespace `--auth-token` / `SUMEX_AUTH_TOKEN` checks.
    for bin_path in [
        env!("CARGO_BIN_EXE_sumex-server"),
        env!("CARGO_BIN_EXE_sumex-worker"),
    ] {
        let ver_out = std::process::Command::new(bin_path)
            .arg("--version")
            .output()
            .expect("run --version");
        assert!(
            ver_out.status.success(),
            "{bin_path} --version failed: {}",
            String::from_utf8_lossy(&ver_out.stderr)
        );
        let ver_str = String::from_utf8_lossy(&ver_out.stdout);
        assert!(
            ver_str.contains(env!("CARGO_PKG_VERSION")),
            "{bin_path} --version did not print pkg version: {ver_str}"
        );

        let empty_cli = std::process::Command::new(bin_path)
            .args(["--auth-token", ""])
            .output()
            .expect("run empty --auth-token");
        assert!(
            !empty_cli.status.success(),
            "{bin_path} --auth-token '' must fail at startup"
        );

        let ws_env = std::process::Command::new(bin_path)
            .env("SUMEX_AUTH_TOKEN", "   ")
            .output()
            .expect("run whitespace SUMEX_AUTH_TOKEN");
        assert!(
            !ws_env.status.success(),
            "{bin_path} SUMEX_AUTH_TOKEN='   ' must fail at startup"
        );
    }
}
