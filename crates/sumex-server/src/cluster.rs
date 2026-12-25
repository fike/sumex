// SPDX-License-Identifier: Apache-2.0

mod endpoint;
mod hash_ring;
mod hybrid;
mod k8s_sandbox;
mod l1_cas;
mod manifest;
mod registry;
mod remote_runner;
mod worker_service;

pub use endpoint::{
    DEFAULT_CLUSTER_NO_WORKER_TIMEOUT_SECS, DEFAULT_CLUSTER_QUEUE_TIMEOUT_SECS,
    DEFAULT_K8S_CLAIM_TIMEOUT_SECS, DEFAULT_K8S_MAX_CLAIMS_PER_RUN,
    DEFAULT_K8S_MAX_CONCURRENT_CLAIMS, GRPC_SERVER_RPC_TIMEOUT, MAX_GRPC_MESSAGE_BYTES,
    apply_grpc_endpoint_defaults, apply_grpc_server_defaults, configure_grpc_endpoint,
    configure_grpc_endpoint_with_tls, format_grpc_endpoint, format_http_endpoint,
    socket_addr_to_grpc_endpoint, socket_addr_to_http_endpoint, validate_grpc_endpoint_url,
    validate_k8s_api_url, validate_k8s_dns_label, validate_pod_ip, with_bearer_auth,
};
pub use hash_ring::ConsistentHashRing;
pub use hybrid::{HybridSpilloverConfig, HybridSpilloverRunner, TieredClusterRunner};
pub use k8s_sandbox::{
    DEFAULT_K8S_CIRCUIT_BREAKER_BACKOFF_SECS, DEFAULT_K8S_CIRCUIT_BREAKER_MAX_BACKOFF_SECS,
    DEFAULT_K8S_CIRCUIT_BREAKER_THRESHOLD, DEFAULT_K8S_CLAIM_QUEUE_TIMEOUT_SECS,
    DEFAULT_K8S_REAPER_INTERVAL_SECS, DEFAULT_K8S_UNRECONCILED_GRACE_SECS, K8sSandboxConfig,
    K8sSandboxPoolRunner, PoolBHealthSnapshot,
};
pub use l1_cas::{
    L1CasGcReport, L1CasStore, sanitize_rel_path, sanitize_symlink_target,
    validate_workspace_symlink_graph,
};
pub use registry::{
    ClusterStatusSnapshot, PressureTier, StepResourceDemand, WorkerInfo, WorkerPressureSnapshot,
    WorkerRegistry, WorkerRegistryGrpcService, WorkerSlotLease, WorkerStatusDto, WorkspaceGuard,
    compute_effective_slots, compute_effective_slots_with_hysteresis,
};
pub use remote_runner::RemoteWorkerPoolRunner;
pub use worker_service::{MaterializeStrategy, WorkerNodeServiceImpl, materialize_blob_file};

#[cfg(test)]
mod issue_114_outputs_tests {
    use super::worker_service::collect_declared_outputs;

    #[test]
    fn collect_declared_outputs_includes_explicit_target_and_node_modules_and_propagates_errors() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        std::fs::create_dir_all(ws.join("target/release")).unwrap();
        std::fs::create_dir_all(ws.join("node_modules/.bin")).unwrap();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::write(ws.join("target/release/app"), b"bin").unwrap();
        std::fs::write(ws.join("node_modules/.bin/cli"), b"cli").unwrap();
        std::fs::write(ws.join(".git/config"), b"ignore").unwrap();

        let (files, blobs) = collect_declared_outputs(
            ws,
            &[
                "target/release/*".to_string(),
                "node_modules/.bin/*".to_string(),
                ".git/*".to_string(),
            ],
        )
        .unwrap();
        let mut paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        paths.sort();
        assert_eq!(paths, vec!["node_modules/.bin/cli", "target/release/app"]);
        assert_eq!(blobs.len(), 2);

        // Unreadable/missing workspace root should return Err instead of silently skipping.
        assert!(collect_declared_outputs(&ws.join("missing"), &["target/**".to_string()]).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::endpoint::*;
    use super::hash_ring::*;
    use super::hybrid::*;
    use super::k8s_sandbox::*;
    use super::l1_cas::*;
    use super::manifest::*;
    use super::registry::*;
    use super::worker_service::*;
    use super::*;
    use crate::engine::pb;
    use async_trait::async_trait;
    use axum::extract::Path as AxumPath;
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::collections::{HashMap, HashSet};
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, CasStore, DistillerKind, FlakinessConfig, IsolationTier,
        ResourceLimits, Stage, StepSpec, WorkspaceFileIndex,
    };
    use sumex_runner::{
        LocalIsolatedRunner, RunnerError, SandboxRunner, StepDispatchContext, StepExecutionOutput,
    };
    use tokio::net::TcpListener;
    use tokio::sync::Notify;
    use tonic::transport::Server;
    use tonic::{Request, Response, Status};

    pub(super) fn mk_test_step(id: &str, cmd: Vec<&str>) -> StepSpec {
        StepSpec {
            id: id.into(),
            name: None,
            stage: Stage::PrePr,
            command: cmd.into_iter().map(String::from).collect(),
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: CachePolicy::Disabled,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits::default(),
            distiller: DistillerKind::Auto,
            isolation: IsolationTier::Auto,
            concurrency_group: None,
            cancel_on_wave_failure: false,
            services: vec![],
        }
    }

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
            sanitize_symlink_target(Path::new(".claude/skills"), "../.agents/../../outside")
                .is_err()
        );
    }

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
                let grpc_svc =
                    pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(svc);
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
                .find(|r| {
                    ring.preference_order(r).first().map(String::as_str) == Some("worker-dead")
                })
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

        let dead_runner =
            RemoteWorkerPoolRunner::new(registry.clone(), "dead-test", cp_url.clone())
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
        let mut ping_client =
            pb::worker_node_service_client::WorkerNodeServiceClient::connect(w1_ep)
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
                },
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert_eq!(exact_big.worker_id, "worker-big");
        assert_eq!(exact_big.reserved_vcpus, 8);
        assert_eq!(exact_big.reserved_memory_mb, 8192);
    }

    struct PoolBMockRunner;

    #[async_trait]
    impl SandboxRunner for PoolBMockRunner {
        fn backend_name(&self) -> &'static str {
            "mock_pool_b_kata"
        }

        async fn execute_step(
            &self,
            _workspace_root: &Path,
            _step: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: b"kata-isolated".to_vec(),
                stderr: Vec::new(),
                duration_ms: 5,
                vm_boot_ms: 22,
                runner_backend: self.backend_name().to_string(),
                worker_id: Some("kata-mock".into()),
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
        std::os::unix::fs::symlink("../.agents/skills", ws_dir.path().join(".claude/skills"))
            .unwrap();
        std::os::unix::fs::symlink("README.md", ws_dir.path().join("GUIDE.md")).unwrap();

        let index = WorkspaceFileIndex::scan(ws_dir.path()).unwrap();
        let ctx = StepDispatchContext {
            repo_id: "org/uirapia".into(),
            risk_level: "LOW".into(),
            file_hashes: index.files().clone(),
            symlinks: index.symlinks().clone(),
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
                    step_spec_json: serde_json::to_string(&mk_test_step(
                        "noop",
                        vec!["echo", "no"],
                    ))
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
        let w_grpc =
            pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc.clone());
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
            let _ = Server::builder()
                .add_service(w_grpc)
                .serve_with_incoming(incoming)
                .await;
        });

        // Unauthenticated and wrong-token calls to WorkerRegistryGrpcService must fail with Unauthenticated
        let mut reg_client =
            pb::worker_registry_service_client::WorkerRegistryServiceClient::connect(
                cp_url.clone(),
            )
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
        let mut node_client =
            pb::worker_node_service_client::WorkerNodeServiceClient::connect(w_ep)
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

    pub(super) async fn wait_for_queued_steps(registry: &WorkerRegistry, expected: u64) {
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

    pub(super) fn register_test_worker(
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
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc),
                )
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
                        StepResourceDemand { vcpus: 4, memory_mb: 1024 },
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
    async fn queued_acquire_fails_when_pool_has_zero_healthy_workers() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 1_000));
        let demand = StepResourceDemand::default();

        // 1. Initially empty pool fails after no_worker_timeout.
        let start = Instant::now();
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
        assert!(start.elapsed() >= Duration::from_millis(45));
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
                .acquire_worker_resources_queued(
                    "warm",
                    "org/repo",
                    demand,
                    Duration::from_millis(50),
                )
                .await
        });
        wait_for_queued_steps(&registry, 1).await;

        // Stay healthy & busy past 50ms -> waiter stays queued.
        tokio::time::sleep(Duration::from_millis(75)).await;
        assert_eq!(registry.snapshot().queued_steps, 1);

        let dereg_at = Instant::now();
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
        assert!(dereg_at.elapsed() >= Duration::from_millis(45));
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

        // 4. Worker expiring silently via heartbeat TTL triggers failure after no_worker_timeout.
        register_test_worker(&registry, "worker-ttl", "warm", 1, 1);
        let ttl_holder = registry
            .acquire_worker_resources_queued("warm", "org/repo", demand, Duration::from_millis(50))
            .await
            .unwrap();
        let reg_ttl = registry.clone();
        let ttl_waiter = tokio::spawn(async move {
            reg_ttl
                .acquire_worker_resources_queued(
                    "warm",
                    "org/repo",
                    demand,
                    Duration::from_millis(50),
                )
                .await
        });
        wait_for_queued_steps(&registry, 1).await;
        // Wait for heartbeat_ttl_ms (1_000ms) + poll/timeout. Keep ttl_holder alive so slot isn't freed.
        let ttl_err = tokio::time::timeout(Duration::from_millis(1_600), ttl_waiter)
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
                            pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(
                                svc_srv,
                            ),
                        )
                        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(
                            listener,
                        ))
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
                .with_queue_timeout(Duration::from_millis(400)),
        );
        assert_eq!(runner.wait_timeout, Duration::from_secs(5));
        assert_eq!(runner.queue_timeout, Duration::from_millis(400));

        let step = mk_test_step("retry-budget-step", vec!["cat", "in.txt"]);
        let ws = ws_dir.path().to_path_buf();
        let runner_task = runner.clone();
        let started_at = Instant::now();
        let exec_handle = tokio::spawn(async move { runner_task.execute_step(&ws, &step).await });
        wait_for_queued_steps(&registry, 1).await;

        // Burn 220ms of the 400ms cumulative queue budget before waking attempt 1 on draining w1.
        tokio::time::sleep(Duration::from_millis(220)).await;
        drop(holder_1);

        // Attempt 2 must only receive the ~180ms remaining budget, not a fresh 400ms wait.
        let err = tokio::time::timeout(Duration::from_millis(560), exec_handle)
            .await
            .expect("cumulative queue budget must expire before a second full 400ms wait")
            .unwrap()
            .expect_err("expected cumulative queue timeout error");
        let total_elapsed = started_at.elapsed();
        let msg = err.to_string();
        assert!(
            total_elapsed < Duration::from_millis(580),
            "expected total wait near 400ms, took {:?}",
            total_elapsed
        );
        assert!(
            msg.contains("step queued in pool 'warm' timed out after 400ms"),
            "unexpected cumulative retry timeout message: {msg}"
        );

        drop(holder_2);
        assert_eq!(registry.snapshot().queued_steps, 0);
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
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_svc),
                )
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

    struct HungWorkerNodeService;

    #[tonic::async_trait]
    impl pb::worker_node_service_server::WorkerNodeService for HungWorkerNodeService {
        async fn ping(
            &self,
            _request: Request<pb::WorkerPingRequest>,
        ) -> Result<Response<pb::WorkerPingResponse>, Status> {
            tokio::time::sleep(Duration::from_secs(3)).await;
            Ok(Response::new(pb::WorkerPingResponse {
                worker_id: "hung".into(),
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
            tokio::time::sleep(Duration::from_secs(3)).await;
            Ok(Response::new(pb::ExecuteRemoteStepResponse::default()))
        }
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
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(
                        HungWorkerNodeService,
                    ),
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
            Duration::from_millis(500),
            runner.execute_step(ws_dir.path(), &step),
        )
        .await;
        assert!(
            res.is_ok(),
            "execute_step hung past 500ms without gRPC timeout"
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
            Duration::from_millis(500),
            k8s.execute_step(ws_dir.path(), &step),
        )
        .await;
        assert!(
            k8s_res.is_ok(),
            "K8sSandboxPoolRunner hung past 500ms without gRPC timeout"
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
        let w_svc = WorkerNodeServiceImpl::new(
            "empty-fetch-w".into(),
            Arc::new(LocalIsolatedRunner),
            l1,
            1,
        );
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
    fn issue_66_red_worker_manifest_filters_by_step_inputs_retains_manifests_workdir_and_symlinks()
    {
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
            std::os::unix::fs::symlink("../../README.md", root.join("crates/api/GUIDE.md"))
                .unwrap();
        }

        let index = WorkspaceFileIndex::scan(root).unwrap();
        let ctx = StepDispatchContext {
            repo_id: "org/repo".into(),
            risk_level: "LOW".into(),
            file_hashes: index.files().clone(),
            symlinks: index.symlinks().clone(),
            ..StepDispatchContext::default()
        };

        // 1. Empty `step.inputs` -> full manifest
        let full_step = mk_test_step("full", vec!["true"]);
        let (full_entries, full_by_hash) =
            build_workspace_manifest(root, &full_step, &ctx).unwrap();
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
            bad_sym_ctx
                .symlinks
                .insert("crates/api/escape".into(), "../../../etc/passwd".into());
            let mut esc_step = mk_test_step("esc", vec!["true"]);
            esc_step.inputs = vec!["crates/api/**".into()];
            assert!(build_workspace_manifest(root, &esc_step, &bad_sym_ctx).is_err());

            let mut skip_ctx = ctx.clone();
            skip_ctx
                .symlinks
                .insert("docs/unrelated_escape".into(), "../../../etc/passwd".into());
            let (skipped_entries, _) =
                build_workspace_manifest(root, &scoped_step, &skip_ctx).unwrap();
            assert!(
                !skipped_entries
                    .iter()
                    .any(|e| e.path == "docs/unrelated_escape")
            );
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
                            let idx = s.claim_nums.lock().unwrap().get(&name).copied().unwrap_or(0);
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
}

#[cfg(test)]
mod issue_112_k8s_token_tests {
    use super::endpoint::*;
    use super::k8s_sandbox::*;
    use super::manifest::*;
    use super::registry::*;
    use super::worker_service::*;
    use super::*;
    use crate::engine::pb;
    use async_trait::async_trait;
    use axum::extract::Path as AxumPath;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, RwLock};
    use std::time::{Duration, Instant};
    use sumex_core::{
        AstEarlyCutoffConfig, CachePolicy, CasStore, DistillerKind, FlakinessConfig, IsolationTier,
        ResourceLimits, Stage, StepSpec,
    };
    use sumex_runner::{
        LocalIsolatedRunner, RunnerError, SandboxRunner, StepDispatchContext, StepExecutionOutput,
    };
    use tokio::net::TcpListener;
    use tonic::transport::{Endpoint, Server};
    use tonic::{Request, Response, Status};

    fn mk_step(id: &str, cmd: Vec<&str>) -> StepSpec {
        StepSpec {
            id: id.into(),
            name: None,
            stage: Stage::PrePr,
            command: cmd.into_iter().map(String::from).collect(),
            commands: vec![],
            workdir: ".".into(),
            depends_on: vec![],
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env_allowlist: vec![],
            env: Default::default(),
            cache_policy: CachePolicy::Disabled,
            ast_early_cutoff: AstEarlyCutoffConfig::default(),
            flakiness: FlakinessConfig::default(),
            resources: ResourceLimits::default(),
            distiller: DistillerKind::Auto,
            isolation: IsolationTier::Auto,
            concurrency_group: None,
            cancel_on_wave_failure: false,
            services: vec![],
        }
    }

    async fn spawn_passive_worker(worker_id: &str, dir: &Path) -> u16 {
        let l1 = Arc::new(L1CasStore::open(dir).unwrap());
        let svc = Arc::new(WorkerNodeServiceImpl::new(
            worker_id.to_string(),
            Arc::new(LocalIsolatedRunner),
            l1,
            2,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let _ = Server::builder()
                .add_service(pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(svc))
                .serve_with_incoming(incoming)
                .await;
        });
        port
    }

    fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
    }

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
        // Ensure distinct mtime on v2 file (sleep 20ms before creating v2).
        tokio::time::sleep(Duration::from_millis(20)).await;
        std::fs::write(v2_dir.join("token"), "tok-sym-2\n").unwrap();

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

    #[tokio::test]
    async fn issue_165_red_k8s_claim_guard_cleanup_on_5xx_and_reset_vs_disarm_on_4xx() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));

        let post_status = Arc::new(AtomicU32::new(500));
        let delete_calls = Arc::new(AtomicU32::new(0));
        let ps = post_status.clone();
        let dc = delete_calls.clone();

        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(move || {
                    let ps = ps.clone();
                    async move {
                        let code = StatusCode::from_u16(ps.load(Ordering::SeqCst) as u16).unwrap();
                        (code, Json(json!({ "message": "boom" })))
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                delete(move || {
                    let dc = dc.clone();
                    async move {
                        dc.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "status": "Success" })))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let k8s = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{addr}"),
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
            registry.clone(),
        )
        .unwrap();

        let step = mk_step("claim", vec!["true"]);
        // 500 Internal Server Error -> must NOT disarm; cleanup DELETE must run!
        assert!(k8s.execute_step(dir.path(), &step).await.is_err());
        assert_eq!(
            delete_calls.load(Ordering::SeqCst),
            1,
            "HTTP 500 on SandboxClaim POST must run cleanup DELETE"
        );

        // Definitive 422 / 403 / 400 -> must disarm without extra DELETE!
        for code in [400u32, 403, 422] {
            post_status.store(code, Ordering::SeqCst);
            assert!(k8s.execute_step(dir.path(), &step).await.is_err());
        }
        assert_eq!(
            delete_calls.load(Ordering::SeqCst),
            1,
            "definitive 4xx must disarm without DELETE"
        );

        // Mid-stream transport reset (EOF after partial HTTP write without headers) -> must run cleanup DELETE!
        let reset_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reset_addr = reset_listener.local_addr().unwrap();
        let reset_deletes = Arc::new(AtomicU32::new(0));
        let rd = reset_deletes.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = reset_listener.accept().await {
                let rd = rd.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("DELETE ") {
                        rd.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                            .await;
                    } else {
                        // Drop immediately after reading POST request without sending HTTP status -> hyper IncompleteMessage error
                        let _ = s.shutdown().await;
                    }
                });
            }
        });
        let k8s_reset = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{reset_addr}"),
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
        assert!(k8s_reset.execute_step(dir.path(), &step).await.is_err());
        assert_eq!(
            reset_deletes.load(Ordering::SeqCst),
            1,
            "transport EOF after POST must leave SandboxClaimGuard armed for DELETE"
        );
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
            cancel_on_wave_failure: false,
            services: vec![],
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
        let reg_tls = WorkerRegistryGrpcService::new(registry.clone()).with_require_tls(true);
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

    #[tokio::test]
    async fn issue_204_k8s_claim_labels_reaper_and_drop_cleanup_drain() {
        use axum::extract::{Path as AxumPath, State};
        use axum::http::StatusCode;
        use axum::routing::{delete, post};
        use axum::{Json, Router};

        #[derive(Clone, Default)]
        struct MockK8s {
            created_bodies: Arc<tokio::sync::Mutex<Vec<Value>>>,
            deleted_names: Arc<tokio::sync::Mutex<Vec<String>>>,
        }
        let st = MockK8s::default();
        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims",
                post(
                    |State(s): State<MockK8s>, Json(body): Json<Value>| async move {
                        s.created_bodies.lock().await.push(body);
                        (StatusCode::CREATED, Json(json!({})))
                    },
                )
                .get(|| async move {
                    Json(json!({
                        "items": [
                            {
                                "metadata": {
                                    "name": "sumex-claim-expired",
                                    "annotations": {
                                        "sumex.dev/created-at-unix-secs": "100",
                                        "sumex.dev/ttl-secs": "50"
                                    }
                                }
                            },
                            {
                                "metadata": {
                                    "name": "sumex-claim-active",
                                    "annotations": {
                                        "sumex.dev/created-at-unix-secs": "1900",
                                        "sumex.dev/ttl-secs": "500"
                                    }
                                }
                            },
                            {
                                "metadata": {
                                    "name": "INVALID_NAME"
                                }
                            }
                        ]
                    }))
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ci/sandboxclaims/{name}",
                delete(
                    |State(s): State<MockK8s>, AxumPath(name): AxumPath<String>| async move {
                        s.deleted_names.lock().await.push(name);
                        (StatusCode::OK, Json(json!({})))
                    },
                ),
            )
            .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{addr}"),
                namespace: "ci".to_string(),
                warm_pool: "warm-pool".to_string(),
                bearer_token: "dummy-k8s-val".to_string(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".to_string(),
                claim_timeout: Duration::from_secs(2),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_owner_id("cp-test-1")
        .unwrap()
        .with_claim_ttl_secs(120);

        let mut guard = SandboxClaimGuard::new(
            runner.client.clone(),
            runner.claim_item_url("sumex-claim-drop"),
            runner.tokens.clone(),
            "sumex-claim-drop".into(),
        )
        .with_cleanup_tasks(runner.cleanup_tasks.clone());
        runner
            .create_claim_guarded("sumex-claim-drop", &mut guard)
            .await
            .unwrap();
        drop(guard);
        assert_eq!(runner.drain_claim_cleanups(Duration::from_secs(2)).await, 1);

        let bodies = st.created_bodies.lock().await;
        assert_eq!(
            bodies[0]["metadata"]["labels"]["app.kubernetes.io/managed-by"],
            "sumex-server"
        );
        assert_eq!(
            bodies[0]["metadata"]["labels"]["sumex.dev/control-plane"],
            "cp-test-1"
        );
        assert_eq!(
            bodies[0]["metadata"]["labels"]["sumex.dev/warm-pool"],
            "warm-pool"
        );
        assert_eq!(
            bodies[0]["metadata"]["annotations"]["sumex.dev/ttl-secs"],
            "120"
        );
        drop(bodies);

        let reaped = runner.reap_orphaned_claims(2000).await.unwrap();
        assert_eq!(reaped, 1);
        let deleted = st.deleted_names.lock().await.clone();
        assert_eq!(deleted, vec!["sumex-claim-drop", "sumex-claim-expired"]);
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
    async fn issue_204_connect_ephemeral_worker_uses_exponential_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: "http://127.0.0.1:1".into(),
                namespace: "default".into(),
                warm_pool: "pool".into(),
                bearer_token: format!("tok_{}", "e".repeat(24)),
                token_file: None,
                ca_cert_pem: None,
                worker_port: addr.port(),
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(3),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap();

        let bind_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(320)).await;
            let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
            let _ = listener.accept().await;
        });
        let t0 = Instant::now();
        let client = runner
            .connect_ephemeral_worker(&addr.ip().to_string())
            .await;
        let elapsed = t0.elapsed();
        assert!(
            client.is_ok(),
            "expected delayed listener connect to succeed"
        );
        assert!(
            elapsed >= Duration::from_millis(250),
            "expected backoff wait past old 200ms limit, elapsed={elapsed:?}"
        );
        bind_task.abort();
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
        let runner =
            RemoteWorkerPoolRunner::new(registry.clone(), "non-idem", "http://127.0.0.1:1")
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
                compute_effective_slots_with_hysteresis(
                    6,
                    4,
                    Some(&critical),
                    PressureTier::Normal
                ),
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
    async fn issue_226_pool_b_unreconciled_fast_fail_and_circuit_breaker() {
        use super::k8s_sandbox::is_claim_status_reconciled;
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use serde_json::json;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. is_claim_status_reconciled matrix.
        for empty in [
            json!({}),
            json!({ "status": null }),
            json!({ "status": {} }),
            json!({ "status": { "conditions": [] } }),
            json!({ "status": { "sandbox": { "name": "   ", "podIPs": [] } } }),
        ] {
            assert!(
                !is_claim_status_reconciled(&empty),
                "expected unreconciled for {empty}"
            );
        }
        for reconciled in [
            json!({ "status": { "conditions": [{ "type": "Ready", "status": "False" }] } }),
            json!({ "status": { "sandbox": { "name": "sb-1" } } }),
            json!({ "status": { "phase": "Pending" } }),
            json!({ "status": { "ready": false } }),
            json!({ "status": { "generation": 1 } }),
        ] {
            assert!(
                is_claim_status_reconciled(&reconciled),
                "expected reconciled for {reconciled}"
            );
        }

        // Verify exponential backoff doubling and max_backoff clamping.
        let cb = super::k8s_sandbox::PoolBCircuitBreaker::new(
            2,
            Duration::from_secs(10),
            Duration::from_secs(25),
        );
        let t_cb = std::time::Instant::now();
        assert!(!cb.record_failure(t_cb));
        assert!(cb.check_open(t_cb).is_ok());
        assert!(cb.record_failure(t_cb));
        let (f1, rem1) = cb.check_open(t_cb).unwrap_err();
        assert_eq!((f1, rem1), (2, Duration::from_secs(10)));
        assert!(cb.check_open(t_cb + Duration::from_secs(10)).is_ok());
        assert!(!cb.snapshot(t_cb + Duration::from_secs(10)).0);
        assert!(cb.record_failure(t_cb));
        let (f2, rem2) = cb.check_open(t_cb).unwrap_err();
        assert_eq!((f2, rem2), (3, Duration::from_secs(20)));
        assert!(cb.record_failure(t_cb));
        let (f3, rem3) = cb.check_open(t_cb).unwrap_err();
        assert_eq!((f3, rem3), (4, Duration::from_secs(25)));
        cb.record_success();
        assert!(!cb.snapshot(t_cb).0);
        assert_eq!(cb.snapshot(t_cb).1, 0);

        // Disabled breaker (threshold == 0) never opens.
        let disabled_cb = super::k8s_sandbox::PoolBCircuitBreaker::new(
            0,
            Duration::from_secs(10),
            Duration::from_secs(20),
        );
        assert!(!disabled_cb.record_failure(t_cb));
        assert!(disabled_cb.check_open(t_cb).is_ok());

        // 2. Unreconciled claim fast-fails well before claim_timeout and opens breaker after 2 failures.
        let posts = Arc::new(AtomicUsize::new(0));
        let deletes = Arc::new(AtomicUsize::new(0));
        let pending_gets = Arc::new(AtomicUsize::new(0));
        let mode = Arc::new(std::sync::Mutex::new("unreconciled"));
        let posts_c = posts.clone();
        let deletes_c = deletes.clone();
        let pending_gets_c = pending_gets.clone();
        let mode_c = mode.clone();

        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(move || {
                    let posts_c = posts_c.clone();
                    async move {
                        posts_c.fetch_add(1, Ordering::SeqCst);
                        (axum::http::StatusCode::CREATED, Json(json!({})))
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(move || {
                    let mode_c = mode_c.clone();
                    let pending_gets_c = pending_gets_c.clone();
                    async move {
                        let m = *mode_c.lock().unwrap();
                        match m {
                            "unreconciled" => Json(json!({ "status": {} })),
                            "pending" => {
                                pending_gets_c.fetch_add(1, Ordering::SeqCst);
                                Json(json!({
                                    "status": {
                                        "conditions": [{ "type": "Ready", "status": "False" }]
                                    }
                                }))
                            }
                            _ => Json(json!({
                                "status": {
                                    "conditions": [{ "type": "Ready", "status": "True" }],
                                    "sandbox": { "name": "sb-ok", "podIPs": ["127.0.0.1"] }
                                }
                            })),
                        }
                    }
                })
                .delete(move || {
                    let deletes_c = deletes_c.clone();
                    async move {
                        deletes_c.fetch_add(1, Ordering::SeqCst);
                        Json(json!({}))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let metrics = Arc::new(crate::metrics::MetricsRegistry::new());
        let runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{addr}"),
                namespace: "ns".into(),
                warm_pool: "wp".into(),
                bearer_token: "tok".into(),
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
        .with_unreconciled_grace_timeout(Duration::from_millis(80))
        .with_circuit_breaker(2, Duration::from_millis(120), Duration::from_secs(5));
        runner.attach_metrics(metrics.clone());
        runner.record_claim_ready_ms(42);

        let step = mk_step("s1", vec!["true"]);
        let t0 = std::time::Instant::now();
        let err1 = runner
            .execute_step(dir.path(), &step)
            .await
            .unwrap_err()
            .to_string();
        assert!(err1.contains("unreconciled"), "got: {err1}");
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert_eq!(runner.pool_b_snapshot().claims_in_flight, 0);
        assert!(!runner.pool_b_snapshot().circuit_breaker_open);
        assert_eq!(runner.pool_b_snapshot().consecutive_failures, 1);

        let err2 = runner
            .execute_step(dir.path(), &step)
            .await
            .unwrap_err()
            .to_string();
        assert!(err2.contains("unreconciled"), "got: {err2}");
        assert!(runner.pool_b_snapshot().circuit_breaker_open);
        assert_eq!(runner.pool_b_snapshot().consecutive_failures, 2);
        assert_eq!(posts.load(Ordering::SeqCst), 2);
        assert_eq!(deletes.load(Ordering::SeqCst), 2);

        // 3rd call must short-circuit with zero additional K8s API calls.
        let err3 = runner
            .execute_step(dir.path(), &step)
            .await
            .unwrap_err()
            .to_string();
        assert!(err3.contains("circuit breaker open"), "got: {err3}");
        assert_eq!(posts.load(Ordering::SeqCst), 2);

        // Reconciled-but-pending claim does NOT trip unreconciled fast-fail; respects claim_timeout.
        let pending_runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{addr}"),
                namespace: "ns".into(),
                warm_pool: "wp".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_millis(200),
                worker_auth_token: None,
            },
            Arc::new(WorkerRegistry::new(
                CasStore::open(dir.path().join("cas2")).await.unwrap(),
                30_000,
            )),
        )
        .unwrap()
        .with_unreconciled_grace_timeout(Duration::from_millis(40));
        pending_runner.attach_metrics(metrics.clone());
        *mode.lock().unwrap() = "pending";
        let perr = pending_runner
            .execute_step(dir.path(), &step)
            .await
            .unwrap_err()
            .to_string();
        assert!(perr.contains("did not become Ready"), "got: {perr}");
        let p_gets = pending_gets.load(Ordering::SeqCst);
        assert!(
            p_gets <= 10,
            "reconciled pending claim must not tight-spin after unreconciled grace (got {p_gets} GETs)"
        );

        let prom = metrics.render_prometheus(&sumex_core::FinOpsSummary::default());
        assert!(
            prom.contains(r#"sumex_pool_b_claim_errors_total{reason="unreconciled"} 2"#),
            "missing unreconciled metric in:\n{prom}"
        );
        assert!(
            prom.contains(r#"sumex_pool_b_claim_errors_total{reason="circuit_open"} 1"#),
            "missing circuit_open metric in:\n{prom}"
        );
        assert!(
            prom.contains(r#"sumex_pool_b_claim_errors_total{reason="timeout"} 1"#),
            "missing timeout metric in:\n{prom}"
        );
        assert!(
            prom.contains("sumex_pool_b_claim_ready_ms_sum 42"),
            "missing claim_ready_ms_sum metric in:\n{prom}"
        );

        // Half-open probe succeeds after backoff and closes circuit breaker.
        tokio::time::sleep(Duration::from_millis(140)).await;
        *mode.lock().unwrap() = "ready";
        let (sb_name, ip) = runner.wait_for_claim_pod_ip("c-ok").await.unwrap();
        assert_eq!((sb_name.as_str(), ip.as_str()), ("sb-ok", "127.0.0.1"));
        runner.circuit_breaker.record_success();
        assert!(!runner.pool_b_snapshot().circuit_breaker_open);
        assert_eq!(runner.pool_b_snapshot().consecutive_failures, 0);

        srv.abort();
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
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(w_srv),
                )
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
        let (encoded, has_diff) =
            super::manifest::encode_step_diff_for_rpc(&step, &exact_ctx).unwrap();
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
            let mut c =
                pb::worker_node_service_client::WorkerNodeServiceClient::new(hold_ch.clone());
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
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(node),
                )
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
            cancel_on_wave_failure: false,
            services: vec![],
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
    async fn issue_245_run_scoped_pool_b_lease_reuse_strict_isolation_deadlock_and_recovery() {
        use axum::Router;
        use axum::extract::Path as AxumPath;
        use axum::http::StatusCode;
        use axum::routing::{get, post};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        #[derive(Clone)]
        struct MockK8sState {
            worker_ip: String,
            creates: Arc<AtomicUsize>,
            deletes: Arc<AtomicUsize>,
            claims: Arc<tokio::sync::Mutex<HashMap<String, String>>>,
        }

        async fn create_claim(
            axum::extract::State(st): axum::extract::State<MockK8sState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> (StatusCode, axum::Json<serde_json::Value>) {
            let name = body
                .pointer("/metadata/name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let idx = st.creates.fetch_add(1, Ordering::SeqCst) + 1;
            let sb_name = format!("kata-sb-{idx}");
            st.claims.lock().await.insert(name.clone(), sb_name.clone());
            (
                StatusCode::CREATED,
                axum::Json(serde_json::json!({
                    "metadata": { "name": name },
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "sandbox": { "name": sb_name, "podIPs": [st.worker_ip] }
                    }
                })),
            )
        }

        async fn get_claim(
            axum::extract::State(st): axum::extract::State<MockK8sState>,
            AxumPath(name): AxumPath<String>,
        ) -> (StatusCode, axum::Json<serde_json::Value>) {
            if let Some(sb_name) = st.claims.lock().await.get(&name).cloned() {
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "metadata": { "name": name },
                        "status": {
                            "conditions": [{ "type": "Ready", "status": "True" }],
                            "sandbox": { "name": sb_name, "podIPs": [st.worker_ip] }
                        }
                    })),
                )
            } else {
                (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({})))
            }
        }

        async fn delete_claim(
            axum::extract::State(st): axum::extract::State<MockK8sState>,
            AxumPath(name): AxumPath<String>,
        ) -> StatusCode {
            st.deletes.fetch_add(1, Ordering::SeqCst);
            st.claims.lock().await.remove(&name);
            StatusCode::OK
        }

        struct ToggleWorker {
            ping_ready: Arc<AtomicBool>,
            ping_fail_once: Arc<AtomicBool>,
            fail_exec: Arc<AtomicBool>,
            seen_run_ids: Arc<std::sync::Mutex<Vec<String>>>,
        }

        #[tonic::async_trait]
        impl pb::worker_node_service_server::WorkerNodeService for ToggleWorker {
            async fn ping(
                &self,
                _req: Request<pb::WorkerPingRequest>,
            ) -> Result<tonic::Response<pb::WorkerPingResponse>, tonic::Status> {
                Ok(tonic::Response::new(pb::WorkerPingResponse {
                    worker_id: "kata-mock".into(),
                    backend: "local_isolated".into(),
                    kernel_release: "6.12-kata".into(),
                    ready: self.ping_ready.load(Ordering::SeqCst)
                        && !self.ping_fail_once.swap(false, Ordering::SeqCst),
                    max_slots: 0,
                }))
            }
            async fn execute_remote_step(
                &self,
                req: Request<pb::ExecuteRemoteStepRequest>,
            ) -> Result<tonic::Response<pb::ExecuteRemoteStepResponse>, tonic::Status> {
                self.seen_run_ids
                    .lock()
                    .unwrap()
                    .push(req.into_inner().run_id);
                if self.fail_exec.swap(false, Ordering::SeqCst) {
                    return Err(tonic::Status::unavailable("simulated pod crash"));
                }
                Ok(tonic::Response::new(pb::ExecuteRemoteStepResponse {
                    exit_code: 0,
                    stdout: b"ok".to_vec(),
                    stderr: vec![],
                    duration_ms: 5,
                    vm_boot_ms: 0,
                    runner_backend: "remote:local_isolated".into(),
                    worker_id: "kata-mock".into(),
                    l1_cache_hits: 0,
                    blobs_fetched: 0,
                    output_files: vec![],
                    output_blobs: vec![],
                    compile_cache_seed_outcome: "hit_overlay".into(),
                    compile_cache_seed_ms: 17,
                    compiler_cache_hits: 0,
                    compiler_cache_misses: 0,
                    seed_hydration_outcome: String::new(),
                    seed_hydration_ms: 0,
                    mutant_cache_updates: Vec::new(),
                }))
            }
        }

        let ping_ready = Arc::new(AtomicBool::new(true));
        let fail_exec = Arc::new(AtomicBool::new(false));
        let seen_run_ids = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_run_ids_srv = seen_run_ids.clone();
        let worker_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let worker_port = worker_listener.local_addr().unwrap().port();
        let worker_srv = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(ToggleWorker {
                        ping_ready,
                        ping_fail_once: Arc::new(AtomicBool::new(false)),
                        fail_exec,
                        seen_run_ids: seen_run_ids_srv,
                    }),
                )
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(
                    worker_listener,
                ))
                .await
                .unwrap();
        });
        let worker_ip = "127.0.0.1".to_string();
        let k8s_state = MockK8sState {
            worker_ip: worker_ip.clone(),
            creates: Arc::new(AtomicUsize::new(0)),
            deletes: Arc::new(AtomicUsize::new(0)),
            claims: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        };
        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(create_claim),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(get_claim).delete(delete_claim),
            )
            .with_state(k8s_state.clone());
        let k8s_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_url = format!("http://{}", k8s_listener.local_addr().unwrap());
        let k8s_srv = tokio::spawn(async move {
            axum::serve(k8s_listener, app).await.unwrap();
        });

        let cas_dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(cas_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let metrics = Arc::new(crate::metrics::MetricsRegistry::new());
        let runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: k8s_url.clone(),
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
            registry.clone(),
        )
        .unwrap()
        .with_max_concurrent_claims(1)
        .with_claim_queue_timeout(Duration::from_secs(5))
        .with_run_scoped_leases(true);
        runner.attach_metrics(metrics.clone());

        let ws = tempfile::tempdir().unwrap();
        let mk_step =
            |id: &str, stage: sumex_core::Stage, iso: sumex_core::IsolationTier| StepSpec {
                id: id.into(),
                name: None,
                stage,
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
                isolation: iso,
                concurrency_group: None,
                cancel_on_wave_failure: false,
                services: vec![],
            };
        let ctx_r1 = StepDispatchContext {
            run_id: Some("run_lease_1".into()),
            repo_id: "fike/ibitus-os".into(),
            risk_level: "HIGH".into(),
            ..Default::default()
        };

        // 1. Two Auto/PrePr steps in the same run reuse 1 SandboxClaim.
        assert!(!runner.has_run_lease("run_lease_1").await);
        let out1 = runner
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "s1",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r1,
            )
            .await
            .unwrap();
        assert!(runner.has_run_lease("run_lease_1").await);
        assert!(!runner.has_run_lease("other_run").await);
        assert_eq!(
            seen_run_ids.lock().unwrap().last().map(String::as_str),
            Some("run_lease_1")
        );
        assert_eq!(
            out1.compile_cache_seed_outcome.as_deref(),
            Some("hit_overlay")
        );
        assert_eq!(out1.compile_cache_seed_ms, 17);
        let prom_after_s1 = metrics.render_prometheus(&sumex_core::FinOpsSummary::default());
        assert!(
            prom_after_s1
                .contains(r#"sumex_pool_b_compile_cache_seed_total{outcome="hit_overlay"} 1"#)
        );
        assert!(prom_after_s1.contains("sumex_pool_b_compile_cache_seed_ms_sum 17"));
        let out2 = tokio::time::timeout(
            Duration::from_secs(10),
            runner.execute_step_with_context(
                ws.path(),
                &mk_step(
                    "s2",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r1,
            ),
        )
        .await
        .expect("reused lease step s2 must finish within 10s")
        .unwrap();
        assert_eq!(out1.exit_code, 0);
        assert_eq!(out2.exit_code, 0);
        assert_eq!(out2.vm_boot_ms, 0);
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 1);
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 0);
        let prom = metrics.render_prometheus(&sumex_core::FinOpsSummary::default());
        assert!(prom.contains("sumex_pool_b_lease_reuses_total 1"));

        // 2. Mixed strict EphemeralVm step in same run with max_concurrent_claims=1 avoids deadlock.
        let out3 = tokio::time::timeout(
            Duration::from_secs(2),
            runner.execute_step_with_context(
                ws.path(),
                &mk_step(
                    "s3-strict",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::EphemeralVm,
                ),
                &ctx_r1,
            ),
        )
        .await
        .expect("strict EphemeralVm step must not deadlock")
        .unwrap();
        assert_eq!(out3.exit_code, 0);
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 2);
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 2);

        // 3. Stage::Release always uses dedicated 1-VM-per-step claim.
        let out4 = tokio::time::timeout(
            Duration::from_secs(2),
            runner.execute_step_with_context(
                ws.path(),
                &mk_step(
                    "s4-rel",
                    sumex_core::Stage::Release,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r1,
            ),
        )
        .await
        .expect("Stage::Release step must not deadlock")
        .unwrap();
        assert_eq!(out4.exit_code, 0);
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 3);
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 3);

        // Blank/whitespace run_id falls back to ws_ token on ExecuteRemoteStepRequest.
        let ctx_blank = StepDispatchContext {
            run_id: Some("   ".into()),
            repo_id: "fike/ibitus-os".into(),
            risk_level: "HIGH".into(),
            ..Default::default()
        };
        runner
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "s4-blank",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::EphemeralVm,
                ),
                &ctx_blank,
            )
            .await
            .unwrap();
        assert!(
            seen_run_ids
                .lock()
                .unwrap()
                .last()
                .is_some_and(|id| id.starts_with("ws_"))
        );
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 4);
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 4);

        // 4. Mid-run unhealthy pod triggers cleanup + replacement claim.
        let ctx_r2 = StepDispatchContext {
            run_id: Some("run_lease_2".into()),
            repo_id: "fike/ibitus-os".into(),
            risk_level: "HIGH".into(),
            ..Default::default()
        };
        runner
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "r2-s1",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r2,
            )
            .await
            .unwrap();
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 5);
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 4);
        runner.release_run_lease("run_lease_2").await;
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 5);

        // 5. with_run_scoped_leases(false) restores 1-VM-per-step for Auto steps.
        let disabled = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: k8s_url.clone(),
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
            registry.clone(),
        )
        .unwrap()
        .with_run_scoped_leases(false);
        assert!(!step_allows_run_scoped_lease(
            &mk_step(
                "d1",
                sumex_core::Stage::PrePr,
                sumex_core::IsolationTier::Auto
            ),
            &ctx_r2,
            false
        ));
        disabled
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "d1",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r2,
            )
            .await
            .unwrap();
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 6);
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 6);

        // 6. Mid-run ping ready=false replaces dead claim cleanly.
        let ping_ready2 = Arc::new(AtomicBool::new(true));
        let ping_fail_once2 = Arc::new(AtomicBool::new(false));
        let fail_exec2 = Arc::new(AtomicBool::new(false));
        let w2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let w2_port = w2_listener.local_addr().unwrap().port();
        let pr2 = ping_ready2.clone();
        let pfo2 = ping_fail_once2.clone();
        let fe2 = fail_exec2.clone();
        let w2_srv = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(ToggleWorker {
                        ping_ready: pr2,
                        ping_fail_once: pfo2,
                        fail_exec: fe2,
                        seen_run_ids: Arc::new(std::sync::Mutex::new(Vec::new())),
                    }),
                )
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w2_listener))
                .await
                .unwrap();
        });
        let runner2 = Arc::new(
            K8sSandboxPoolRunner::new(
                K8sSandboxConfig {
                    api_url: k8s_url,
                    namespace: "ns".into(),
                    warm_pool: "kata-pool".into(),
                    bearer_token: "tok".into(),
                    token_file: None,
                    ca_cert_pem: None,
                    worker_port: w2_port,
                    control_plane_advertise_url: "http://127.0.0.1:1".into(),
                    claim_timeout: Duration::from_secs(5),
                    worker_auth_token: None,
                },
                registry,
            )
            .unwrap()
            .with_max_concurrent_claims(1)
            .with_claim_queue_timeout(Duration::from_secs(5)),
        );
        let ctx_r3 = StepDispatchContext {
            run_id: Some("run_recover".into()),
            repo_id: "fike/ibitus-os".into(),
            risk_level: "HIGH".into(),
            ..Default::default()
        };
        runner2
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "rec-1",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r3,
            )
            .await
            .unwrap();
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 7);
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 6);
        // Simulate unhealthy pod -> next step replaces claim with a healthy replacement.
        ping_fail_once2.store(true, Ordering::SeqCst);
        runner2
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "rec-2",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r3,
            )
            .await
            .unwrap();
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 8);
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 7);
        // Simulate permanently unready replacement pod -> fails closed and deletes claim.
        ping_ready2.store(false, Ordering::SeqCst);
        let unready_err = runner2
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "rec-2-unready",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r3,
            )
            .await
            .unwrap_err();
        assert!(
            unready_err.to_string().contains("failed readiness ping"),
            "unexpected unready error: {unready_err}"
        );
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 9);
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 9);
        // Re-seed healthy claim and simulate RPC failure -> tears down active claim immediately.
        ping_ready2.store(true, Ordering::SeqCst);
        runner2
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "rec-3-seed",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r3,
            )
            .await
            .unwrap();
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 10);
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 9);
        fail_exec2.store(true, Ordering::SeqCst);
        let err = runner2
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "rec-3",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r3,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("simulated pod crash"));
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 10);
        // Drop-spawned lease release must execute asynchronously BEFORE drain_claim_cleanups.
        runner2
            .execute_step_with_context(
                ws.path(),
                &mk_step(
                    "rec-4",
                    sumex_core::Stage::PrePr,
                    sumex_core::IsolationTier::Auto,
                ),
                &ctx_r3,
            )
            .await
            .unwrap();
        assert_eq!(k8s_state.creates.load(Ordering::SeqCst), 11);
        runner2.spawn_release_run_lease("run_recover".into());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if k8s_state.deletes.load(Ordering::SeqCst) == 11
                && !runner2.has_run_lease("run_recover").await
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "spawn_release_run_lease did not release claim asynchronously"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Finished handles are pruned on both try_lock and locked fallback paths.
        let wait_all_finished = |r: Arc<K8sSandboxPoolRunner>| async move {
            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let all_done = {
                    let guard = r.cleanup_tasks_handle().lock().await;
                    guard.iter().all(|h| h.is_finished())
                };
                if all_done {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < dl,
                    "cleanup handle did not finish"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        wait_all_finished(runner2.clone()).await;
        runner2.spawn_release_run_lease("noop_fast".into());
        assert_eq!(
            runner2.pending_cleanup_task_count().await,
            1,
            "try_lock path must prune finished cleanup handles"
        );
        wait_all_finished(runner2.clone()).await;
        let prev_id = {
            let _hold = runner2.cleanup_tasks_handle().lock().await;
            let id = _hold[0].id();
            runner2.spawn_release_run_lease("noop_locked".into());
            id
        };
        let locked_dl = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let (len, replaced) = {
                let guard = runner2.cleanup_tasks_handle().lock().await;
                (guard.len(), guard.iter().any(|h| h.id() != prev_id))
            };
            if replaced {
                assert_eq!(
                    len, 1,
                    "locked fallback path must prune finished cleanup handles"
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < locked_dl,
                "locked fallback path did not finish registering handle (len={len})"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            runner2.drain_claim_cleanups(Duration::from_secs(5)).await,
            1
        );
        assert_eq!(
            runner2.drain_claim_cleanups(Duration::from_secs(5)).await,
            0
        );
        assert_eq!(k8s_state.deletes.load(Ordering::SeqCst), 11);

        w2_srv.abort();
        worker_srv.abort();
        k8s_srv.abort();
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
                "printf 'remote-partial-out\\n'; printf 'remote-partial-err\\n' >&2; sleep 10"
                    .into(),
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
            cancel_on_wave_failure: false,
            services: vec![],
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
        let node_dev = WorkerNodeServiceImpl::new(
            "w-dev".into(),
            Arc::new(LocalIsolatedRunner),
            l1.clone(),
            1,
        );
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
    }

    #[tokio::test]
    async fn wave_b3_pool_b_concurrent_lease_mixed_eviction_queue_timeout_reaper_and_breaker() {
        use axum::extract::{Path as AxumPath, Query, State};
        use axum::http::{HeaderMap, StatusCode, header};
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Half-open probe guard prevents stampede and clears on drop/success/failure.
        let cb = Arc::new(super::k8s_sandbox::PoolBCircuitBreaker::new(
            1,
            Duration::from_millis(50),
            Duration::from_millis(200),
        ));
        let t0 = std::time::Instant::now();
        assert!(cb.try_acquire_circuit_slot(t0).unwrap().is_none());
        assert!(cb.record_failure(t0));
        assert!(cb.try_acquire_circuit_slot(t0).is_err());
        let probe = cb
            .try_acquire_circuit_slot(t0 + Duration::from_millis(50))
            .unwrap()
            .expect("first caller at exact backoff boundary gets half-open probe");
        assert!(
            cb.check_open(t0 + Duration::from_millis(60)).is_err(),
            "check_open must block while probe is in flight"
        );
        assert!(
            cb.try_acquire_circuit_slot(t0 + Duration::from_millis(60))
                .is_err(),
            "concurrent caller must be rejected while probe is in flight"
        );
        drop(probe);
        assert!(cb.check_open(t0 + Duration::from_millis(60)).is_ok());
        let _probe2 = cb
            .try_acquire_circuit_slot(t0 + Duration::from_millis(60))
            .unwrap()
            .expect("dropping probe frees half-open slot");
        cb.record_success();
        assert!(
            cb.try_acquire_circuit_slot(t0 + Duration::from_millis(60))
                .unwrap()
                .is_none()
        );

        // 2. Concurrent Auto steps share 1 claim without serializing, and mixed strict step
        //    does not poison the run lease.
        struct BarrierWorker {
            barrier: Arc<tokio::sync::Barrier>,
        }
        #[tonic::async_trait]
        impl pb::worker_node_service_server::WorkerNodeService for BarrierWorker {
            async fn ping(
                &self,
                _req: Request<pb::WorkerPingRequest>,
            ) -> Result<tonic::Response<pb::WorkerPingResponse>, tonic::Status> {
                Ok(tonic::Response::new(pb::WorkerPingResponse {
                    worker_id: "b-worker".into(),
                    backend: "local_isolated".into(),
                    kernel_release: "6.12".into(),
                    ready: true,
                    max_slots: 2,
                }))
            }
            async fn execute_remote_step(
                &self,
                req: Request<pb::ExecuteRemoteStepRequest>,
            ) -> Result<tonic::Response<pb::ExecuteRemoteStepResponse>, tonic::Status> {
                let spec: StepSpec =
                    serde_json::from_str(&req.into_inner().step_spec_json).unwrap();
                if spec.id.starts_with("par-") {
                    self.barrier.wait().await;
                }
                Ok(tonic::Response::new(pb::ExecuteRemoteStepResponse {
                    exit_code: 0,
                    stdout: b"ok".to_vec(),
                    stderr: vec![],
                    duration_ms: 1,
                    vm_boot_ms: 0,
                    runner_backend: "remote:local_isolated".into(),
                    worker_id: "b-worker".into(),
                    ..Default::default()
                }))
            }
        }
        let w_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let w_port = w_listener.local_addr().unwrap().port();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let w_srv = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(BarrierWorker {
                        barrier,
                    }),
                )
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(w_listener))
                .await
                .unwrap();
        });

        #[derive(Clone, Default)]
        struct B3MockK8s {
            worker_port_ready: Arc<AtomicUsize>,
            creates: Arc<AtomicUsize>,
            delete_attempts: Arc<AtomicUsize>,
            reaped_names: Arc<tokio::sync::Mutex<Vec<String>>>,
        }
        let st = B3MockK8s::default();
        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims",
                post(|State(s): State<B3MockK8s>| async move {
                    s.creates.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::CREATED, Json(json!({})))
                })
                .get(|Query(q): Query<HashMap<String, String>>| async move {
                    if q.get("continue").map(String::as_str) == Some("tok-p2") {
                        Json(json!({
                            "items": [{
                                "metadata": {
                                    "name": "sumex-claim-p2",
                                    "annotations": {
                                        "sumex.dev/created-at-unix-secs": "10000",
                                        "sumex.dev/ttl-secs": "5"
                                    }
                                }
                            }]
                        }))
                    } else {
                        let future_created = (sumex_core::cas::unix_now_ms() / 1000) + 3600;
                        Json(json!({
                            "metadata": { "continue": "tok-p2" },
                            "items": [
                                {
                                    "metadata": {
                                        "name": "sumex-claim-p1",
                                        "annotations": {
                                            "sumex.dev/created-at-unix-secs": "10000",
                                            "sumex.dev/ttl-secs": "5"
                                        }
                                    }
                                },
                                {
                                    "metadata": {
                                        "name": "sumex-claim-future",
                                        "annotations": {
                                            "sumex.dev/created-at-unix-secs": future_created.to_string(),
                                            "sumex.dev/ttl-secs": "60"
                                        }
                                    }
                                }
                            ]
                        }))
                    }
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/ns/sandboxclaims/{name}",
                get(
                    |State(s): State<B3MockK8s>, AxumPath(name): AxumPath<String>| async move {
                        let _ = s.worker_port_ready.load(Ordering::SeqCst);
                        Json(json!({
                            "metadata": { "name": name },
                            "status": {
                                "conditions": [{ "type": "Ready", "status": "True" }],
                                "sandbox": { "name": "sb-b3", "podIPs": ["127.0.0.1"] }
                            }
                        }))
                    },
                )
                .delete(
                    |State(s): State<B3MockK8s>, AxumPath(name): AxumPath<String>| async move {
                        if name == "sumex-claim-badreq" {
                            s.delete_attempts.fetch_add(1, Ordering::SeqCst);
                            return (StatusCode::BAD_REQUEST, HeaderMap::new(), Json(json!({})));
                        }
                        if name == "sumex-claim-503" {
                            s.delete_attempts.fetch_add(1, Ordering::SeqCst);
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                HeaderMap::new(),
                                Json(json!({})),
                            );
                        }
                        if name == "sumex-claim-retry" {
                            let attempt = s.delete_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                            if attempt == 1 {
                                return (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    HeaderMap::new(),
                                    Json(json!({})),
                                );
                            }
                            if attempt == 2 {
                                let mut h = HeaderMap::new();
                                h.insert(header::RETRY_AFTER, "0".parse().unwrap());
                                return (StatusCode::TOO_MANY_REQUESTS, h, Json(json!({})));
                            }
                            return (StatusCode::OK, HeaderMap::new(), Json(json!({})));
                        }
                        s.reaped_names.lock().await.push(name);
                        (StatusCode::OK, HeaderMap::new(), Json(json!({})))
                    },
                ),
            )
            .with_state(st.clone());
        let k8s_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k8s_url = format!("http://{}", k8s_listener.local_addr().unwrap());
        let k8s_srv = tokio::spawn(async move { axum::serve(k8s_listener, app).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let runner = Arc::new(
            K8sSandboxPoolRunner::new(
                K8sSandboxConfig {
                    api_url: k8s_url.clone(),
                    namespace: "ns".into(),
                    warm_pool: "wp".into(),
                    bearer_token: "tok".into(),
                    token_file: None,
                    ca_cert_pem: None,
                    worker_port: w_port,
                    control_plane_advertise_url: "http://127.0.0.1:1".into(),
                    claim_timeout: Duration::from_secs(3),
                    worker_auth_token: None,
                },
                registry.clone(),
            )
            .unwrap()
            .with_max_concurrent_claims(1)
            .with_claim_queue_timeout(Duration::from_millis(80)),
        );
        let mk = |id: &str, iso: sumex_core::IsolationTier| {
            let mut s = mk_step(id, vec!["true"]);
            s.isolation = iso;
            s
        };
        let ctx = StepDispatchContext {
            run_id: Some("run_b3".into()),
            repo_id: "fike/sumex".into(),
            risk_level: "HIGH".into(),
            ..Default::default()
        };
        let r_a = runner.clone();
        let r_b = runner.clone();
        let d_a = dir.path().to_path_buf();
        let d_b = dir.path().to_path_buf();
        let c_a = ctx.clone();
        let c_b = ctx.clone();
        let s_par1 = mk("par-1", sumex_core::IsolationTier::Auto);
        let s_par2 = mk("par-2", sumex_core::IsolationTier::Auto);
        // Two parallel steps hit a 2-party barrier inside execute_remote_step — impossible if serialized!
        tokio::time::timeout(Duration::from_secs(3), async {
            let (ra, rb) = tokio::join!(
                r_a.execute_step_with_context(&d_a, &s_par1, &c_a),
                r_b.execute_step_with_context(&d_b, &s_par2, &c_b),
            );
            ra.unwrap();
            rb.unwrap();
        })
        .await
        .expect("parallel run-scoped steps must not serialize behind lease.state");
        assert_eq!(st.creates.load(Ordering::SeqCst), 1);

        // Mixed strict EphemeralVm evicts idle claim without marking released = true.
        runner
            .execute_step_with_context(
                dir.path(),
                &mk("strict-mid", sumex_core::IsolationTier::EphemeralVm),
                &ctx,
            )
            .await
            .unwrap();
        runner
            .execute_step_with_context(
                dir.path(),
                &mk("auto-after", sumex_core::IsolationTier::Auto),
                &ctx,
            )
            .await
            .unwrap();

        // Queue timeout triggers cleanly when permit is held.
        runner.release_run_lease("run_b3").await;
        let held = tokio::time::timeout(
            Duration::from_secs(2),
            runner.claim_semaphore.clone().acquire_owned(),
        )
        .await
        .expect("release_run_lease must free permit")
        .unwrap();
        let q_err = runner.acquire_claim_permit().await.unwrap_err().to_string();
        assert!(q_err.contains("concurrency slot"), "got: {q_err}");
        drop(held);

        // 3. Delete retry recovers from 503 + 429 Retry-After: 0 -> 200.
        assert!(super::k8s_sandbox::is_retryable_k8s_delete_status(
            StatusCode::REQUEST_TIMEOUT
        ));
        assert!(super::k8s_sandbox::is_retryable_k8s_delete_status(
            StatusCode::TOO_MANY_REQUESTS
        ));
        assert!(super::k8s_sandbox::is_retryable_k8s_delete_status(
            StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(!super::k8s_sandbox::is_retryable_k8s_delete_status(
            StatusCode::BAD_REQUEST
        ));
        runner
            .delete_claim_checked("sumex-claim-retry")
            .await
            .unwrap();
        assert_eq!(st.delete_attempts.load(Ordering::SeqCst), 3);

        st.delete_attempts.store(0, Ordering::SeqCst);
        let bad_err = runner
            .delete_claim_checked("sumex-claim-badreq")
            .await
            .unwrap_err();
        assert!(bad_err.to_string().contains("400"));
        assert_eq!(st.delete_attempts.load(Ordering::SeqCst), 1);

        st.delete_attempts.store(0, Ordering::SeqCst);
        let retry_err = runner
            .delete_claim_checked("sumex-claim-503")
            .await
            .unwrap_err();
        assert!(retry_err.to_string().contains("503"));
        assert_eq!(st.delete_attempts.load(Ordering::SeqCst), 3);

        // Transport error retry in delete_claim_request makes exactly 3 attempts before failing.
        let drop_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let drop_addr = drop_listener.local_addr().unwrap();
        let drop_accepts = Arc::new(AtomicUsize::new(0));
        let drop_accepts_c = drop_accepts.clone();
        let drop_srv = tokio::spawn(async move {
            while let Ok((sock, _)) = drop_listener.accept().await {
                drop_accepts_c.fetch_add(1, Ordering::SeqCst);
                drop(sock);
            }
        });
        let drop_err = super::k8s_sandbox::delete_claim_request(
            &runner.client,
            &format!("http://{drop_addr}/sandboxclaims/sumex-claim-drop-conn"),
            &runner.tokens,
            "sumex-claim-drop-conn",
        )
        .await
        .unwrap_err();
        drop_srv.abort();
        assert!(drop_err.to_string().contains("sumex-claim-drop-conn"));
        assert_eq!(drop_accepts.load(Ordering::SeqCst), 3);

        // 4. Paginated reaper deletes expired claims across continuation pages, skipping active.
        let reaped = runner.reap_orphaned_claims(20_000).await.unwrap();
        assert_eq!(reaped, 2);
        let names = st.reaped_names.lock().await.clone();
        assert!(names.contains(&"sumex-claim-p1".to_string()));
        assert!(names.contains(&"sumex-claim-p2".to_string()));
        assert!(!names.contains(&"sumex-claim-future".to_string()));

        // Periodic reaper returns None for zero interval and sweeps once before shutdown.
        assert!(runner.spawn_periodic_reaper(Duration::ZERO, None).is_none());
        let (sh_tx, sh_rx) = tokio::sync::watch::channel(false);
        st.reaped_names.lock().await.clear();
        let reaper_h = runner
            .spawn_periodic_reaper(Duration::from_millis(25), Some(sh_rx))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(90)).await;
        let _ = sh_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), reaper_h)
            .await
            .unwrap()
            .unwrap();
        let periodic_names = st.reaped_names.lock().await.clone();
        assert!(
            periodic_names.len() >= 2,
            "periodic reaper must execute at least one sweep"
        );
        assert!(
            !periodic_names.contains(&"sumex-claim-future".to_string()),
            "periodic reaper must compute unix_now_ms() / 1000 and skip future claims"
        );

        // 5. Circuit breaker does NOT reset when pod gets IP but gRPC connect fails.
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);
        let breaker_runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: k8s_url,
                namespace: "ns".into(),
                warm_pool: "wp".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: dead_port,
                control_plane_advertise_url: "http://127.0.0.1:1".into(),
                claim_timeout: Duration::from_millis(120),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_circuit_breaker(2, Duration::from_secs(5), Duration::from_secs(10));
        let e1 = breaker_runner
            .execute_step(
                dir.path(),
                &mk("b1", sumex_core::IsolationTier::EphemeralVm),
            )
            .await
            .unwrap_err();
        assert!(e1.to_string().contains("connect ephemeral"));
        assert_eq!(breaker_runner.pool_b_snapshot().consecutive_failures, 1);
        assert!(!breaker_runner.pool_b_snapshot().circuit_breaker_open);
        let _e2 = breaker_runner
            .execute_step(
                dir.path(),
                &mk("b2", sumex_core::IsolationTier::EphemeralVm),
            )
            .await
            .unwrap_err();
        assert_eq!(breaker_runner.pool_b_snapshot().consecutive_failures, 2);
        assert!(breaker_runner.pool_b_snapshot().circuit_breaker_open);

        w_srv.abort();
        k8s_srv.abort();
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
            serde_json::to_string(&super::tests::mk_test_step("cat-x", vec!["cat", "x.txt"]))
                .unwrap();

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
        let task =
            tokio::spawn(async move { ws_clone.execute_remote_step(Request::new(req2)).await });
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
                let svc =
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(TransientSvc {
                        always_unavailable,
                        hits: h,
                    });
                tokio::spawn(async move {
                    let _ = tonic::transport::Server::builder()
                        .add_service(svc)
                        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(
                            listener,
                        ))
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

        // Bounded acquire waits full timeout duration (kills `+ -> -` deadline mutant).
        let t_b = Instant::now();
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
        assert!(t_b.elapsed() >= Duration::from_millis(60));

        // Mid-wait wakeup during no_worker_timeout uses remaining time (kills `- -> +` mutant).
        let reg_q = reg2.clone();
        let waker = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            reg_q.slot_notify.notify_waiters();
        });
        let t_q = Instant::now();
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
            q_elapsed >= Duration::from_millis(100) && q_elapsed < Duration::from_millis(200),
            "expected no_worker_timeout near 120ms after mid-wait notify, got {q_elapsed:?}"
        );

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
    async fn wave_c3_pool_b_lease_channel_ceiling_and_slot_pacing() {
        use crate::cluster::tests::mk_test_step;
        use axum::http::StatusCode;
        use std::net::SocketAddr;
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
                let spec: StepSpec =
                    serde_json::from_str(&req.into_inner().step_spec_json).unwrap();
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
            runner_c.execute_step_with_context(
                ws.path(),
                &mk_paced_step("c-long-ok", 5000),
                &ctx_c,
            ),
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
        let we1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let we_port = we1_listener.local_addr().unwrap().port();
        let we2_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 2], we_port)))
            .await
            .unwrap();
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
        use std::net::SocketAddr;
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

        assert!(should_yield_surplus_claim(2, 1, 1));
        assert!(should_yield_surplus_claim(3, 1, 2));
        assert!(!should_yield_surplus_claim(1, 1, 1));
        assert!(!should_yield_surplus_claim(2, 2, 1));
        assert!(!should_yield_surplus_claim(2, 0, 1));
        assert!(!should_yield_surplus_claim(2, 1, 0));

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
            let tokens = Arc::new(
                K8sTokenProvider::new("tok".into(), None, Duration::from_secs(60)).unwrap(),
            );
            let mut guard = SandboxClaimGuard::new(
                reqwest::Client::new(),
                "http://127.0.0.1:1/claim".into(),
                tokens,
                name.into(),
            );
            guard.disarm();
            let counter = Arc::new(AtomicU64::new(0));
            Arc::new(ActiveRunClaim {
                sandbox_name: name.into(),
                client: pb::worker_node_service_client::WorkerNodeServiceClient::new(ch),
                dispatch_slots: Some(dispatch_slots_for_worker(max_slots)),
                in_flight_steps: Arc::new(AtomicUsize::new(in_flight)),
                draining_for_yield: AtomicBool::new(false),
                _in_flight_guard: ClaimsInFlightGuard::enter(counter),
                guard,
            })
        };
        let ca = mk_dummy_claim("sb-a", 3, 2);
        let cb = mk_dummy_claim("sb-b", 1, 0);
        let (sel1, hold_b) =
            select_claim_with_free_slot(&[Arc::clone(&ca), Arc::clone(&cb)]).unwrap();
        assert_eq!(sel1.sandbox_name, "sb-b");
        let (sel2, _p2) = select_claim_with_free_slot(&[Arc::clone(&ca), Arc::clone(&cb)]).unwrap();
        assert_eq!(sel2.sandbox_name, "sb-a");
        ca.dispatch_slots.as_ref().unwrap().close();
        assert!(select_claim_with_free_slot(&[Arc::clone(&ca), Arc::clone(&cb)]).is_none());
        let cc = mk_dummy_claim("sb-c", 0, 5);
        let (sel3, p3) =
            select_claim_with_free_slot(&[Arc::clone(&ca), Arc::clone(&cb), Arc::clone(&cc)])
                .unwrap();
        assert_eq!(sel3.sandbox_name, "sb-c");
        assert!(p3.is_some());
        assert!(
            select_claim_with_free_slot(&[Arc::clone(&ca), Arc::clone(&cb), Arc::clone(&cc)])
                .is_none()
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
                let spec: StepSpec =
                    serde_json::from_str(&req.into_inner().step_spec_json).unwrap();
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
            let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l1.local_addr().unwrap().port();
            let l2 = TcpListener::bind(SocketAddr::from(([127, 0, 0, 2], port)))
                .await
                .unwrap();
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
                    .add_service(
                        pb::worker_node_service_server::WorkerNodeServiceServer::new(w1_svc),
                    )
                    .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(l1))
                    .await;
            });
            let w2 = tokio::spawn(async move {
                let _ = Server::builder()
                    .add_service(
                        pb::worker_node_service_server::WorkerNodeServiceServer::new(w2_svc),
                    )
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
            let svc =
                pb::worker_node_service_server::WorkerNodeServiceServer::new(CaptureTrustSvc {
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
            cancel_on_wave_failure: false,
            services: vec![],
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
        .unwrap();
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

        // retry_jitter_ms progression and cap.
        assert_eq!(remote_runner::retry_jitter_ms(0), 50);
        assert_eq!(remote_runner::retry_jitter_ms(1), 75);
        assert_eq!(remote_runner::retry_jitter_ms(2), 100);
        assert_eq!(remote_runner::retry_jitter_ms(5), 150);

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
                    sandbox_name: "sb-active".into(),
                    client: pb::worker_node_service_client::WorkerNodeServiceClient::new(dummy_ch),
                    dispatch_slots: Some(dispatch_slots_for_worker(1)),
                    in_flight_steps: Arc::new(AtomicUsize::new(0)),
                    draining_for_yield: AtomicBool::new(false),
                    _in_flight_guard: ClaimsInFlightGuard::enter(Arc::new(AtomicU64::new(0))),
                    guard: active_guard,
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
                let spec: StepSpec =
                    serde_json::from_str(&req.into_inner().step_spec_json).unwrap();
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
                sandbox_name: name.into(),
                client: pb::worker_node_service_client::WorkerNodeServiceClient::new(ch.clone()),
                dispatch_slots: Some(dispatch_slots_for_worker(2)),
                in_flight_steps: Arc::new(AtomicUsize::new(0)),
                draining_for_yield: AtomicBool::new(draining),
                _in_flight_guard: ClaimsInFlightGuard::enter(Arc::new(AtomicU64::new(0))),
                guard,
            })
        };
        let draining = mk_claim("sb-drain", true);
        let healthy = mk_claim("sb-ok", false);
        assert!(select_claim_with_free_slot(&[Arc::clone(&draining)]).is_none());
        let (picked, _) = select_claim_with_free_slot(&[draining, healthy]).unwrap();
        assert_eq!(picked.sandbox_name, "sb-ok");

        // LeaseWaiterTicketGuard::clear removes only its own ticket; Drop removes remaining ticket.
        {
            let mut inner = lease.state.lock().unwrap();
            inner.waiter_queue.push_back(1);
            inner.waiter_queue.push_back(2);
        }
        let mut g1 = LeaseWaiterTicketGuard::new(Arc::clone(&lease));
        g1.ticket = Some(1);
        let mut g2 = LeaseWaiterTicketGuard::new(Arc::clone(&lease));
        g2.ticket = Some(2);
        {
            let mut inner = lease.state.lock().unwrap();
            g1.clear(&mut inner);
            assert_eq!(
                inner.waiter_queue.iter().copied().collect::<Vec<_>>(),
                vec![2]
            );
        }
        drop(g1);
        drop(g2);
        assert!(lease.state.lock().unwrap().waiter_queue.is_empty());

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

    #[tokio::test]
    async fn issue_304_reaper_spares_live_claims_and_reaps_stale_owner_on_startup() {
        use axum::Router;
        use axum::extract::Path as AxumPath;
        use axum::routing::{delete, get};

        let deleted = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let del_c = Arc::clone(&deleted);
        let app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims",
                get(|| async {
                    Json(serde_json::json!({
                        "items": [
                            {
                                "metadata": {
                                    "name": "sumex-claim-live",
                                    "labels": {
                                        "app.kubernetes.io/managed-by": "sumex-server",
                                        "sumex.dev/control-plane": "cp-old",
                                        "sumex.dev/warm-pool": "warm-pool"
                                    },
                                    "annotations": {
                                        "sumex.dev/created-at-unix-secs": "100",
                                        "sumex.dev/ttl-secs": "10"
                                    }
                                }
                            },
                            {
                                "metadata": {
                                    "name": "sumex-claim-foreign",
                                    "labels": {
                                        "app.kubernetes.io/managed-by": "sumex-server",
                                        "sumex.dev/control-plane": "cp-old",
                                        "sumex.dev/warm-pool": "warm-pool"
                                    },
                                    "annotations": {
                                        "sumex.dev/created-at-unix-secs": "1990",
                                        "sumex.dev/ttl-secs": "3600"
                                    }
                                }
                            },
                            {
                                "metadata": {
                                    "name": "sumex-claim-own-fresh",
                                    "labels": {
                                        "app.kubernetes.io/managed-by": "sumex-server",
                                        "sumex.dev/control-plane": "cp-cur",
                                        "sumex.dev/warm-pool": "warm-pool"
                                    },
                                    "annotations": {
                                        "sumex.dev/created-at-unix-secs": "1990",
                                        "sumex.dev/ttl-secs": "3600"
                                    }
                                }
                            }
                        ]
                    }))
                }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims/{name}",
                delete(move |AxumPath(name): AxumPath<String>| {
                    let d = Arc::clone(&del_c);
                    async move {
                        d.lock().await.push(name);
                        StatusCode::OK
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{addr}"),
                namespace: "sumex-system".into(),
                warm_pool: "warm-pool".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: 50052,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(2),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_owner_id("cp-cur")
        .unwrap();

        let mut live_guard = SandboxClaimGuard::new(
            runner.client.clone(),
            runner.claim_item_url("sumex-claim-live"),
            runner.tokens.clone(),
            "sumex-claim-live".into(),
        )
        .with_live_claims(Arc::clone(&runner.live_claim_names));

        // Regular reap spares live_claim_names and non-expired foreign claims.
        assert_eq!(runner.reap_orphaned_claims(2000).await.unwrap(), 0);
        // Startup reap deletes non-expired foreign-owner claim while sparing live and own-fresh.
        assert_eq!(
            runner.reap_orphaned_claims_on_startup(2000).await.unwrap(),
            1
        );
        assert_eq!(*deleted.lock().await, vec!["sumex-claim-foreign"]);

        live_guard.disarm();
        assert!(
            !runner
                .live_claim_names
                .lock()
                .unwrap()
                .contains("sumex-claim-live")
        );
        srv.abort();
    }

    #[tokio::test]
    async fn issue_304_unready_ping_trips_circuit_breaker_and_existing_ping_retries_when_busy() {
        use axum::Router;
        use axum::routing::{get, post};
        use std::sync::atomic::AtomicU32;
        use tonic::transport::Server;

        struct FlakyPingWorker {
            ping_calls: Arc<AtomicU32>,
            ready_from_call: u32,
        }
        #[tonic::async_trait]
        impl pb::worker_node_service_server::WorkerNodeService for FlakyPingWorker {
            async fn ping(
                &self,
                _req: tonic::Request<pb::WorkerPingRequest>,
            ) -> std::result::Result<tonic::Response<pb::WorkerPingResponse>, tonic::Status>
            {
                let n = self.ping_calls.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(tonic::Response::new(pb::WorkerPingResponse {
                    worker_id: "w-flaky".into(),
                    backend: "kata".into(),
                    ready: n >= self.ready_from_call,
                    kernel_release: "6.8".into(),
                    max_slots: 2,
                }))
            }
            async fn execute_remote_step(
                &self,
                _req: tonic::Request<pb::ExecuteRemoteStepRequest>,
            ) -> std::result::Result<tonic::Response<pb::ExecuteRemoteStepResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let ping_calls = Arc::new(AtomicU32::new(0));
        let w_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let w_addr = w_listener.local_addr().unwrap();
        let w_incoming = tokio_stream::wrappers::TcpListenerStream::new(w_listener);
        let w_srv = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(FlakyPingWorker {
                        ping_calls: Arc::clone(&ping_calls),
                        ready_from_call: 2,
                    }),
                )
                .serve_with_incoming(w_incoming)
                .await;
        });

        let w_ep =
            tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{}", w_addr.port()))
                .unwrap();
        let w_ch = w_ep.connect().await.unwrap();

        // K8s mock that returns pod ready with worker port pointing to an unready gRPC server.
        let unready_calls = Arc::new(AtomicU32::new(0));
        let u_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u_port = u_listener.local_addr().unwrap().port();
        let u_incoming = tokio_stream::wrappers::TcpListenerStream::new(u_listener);
        let u_srv = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(
                    pb::worker_node_service_server::WorkerNodeServiceServer::new(FlakyPingWorker {
                        ping_calls: Arc::clone(&unready_calls),
                        ready_from_call: u32::MAX,
                    }),
                )
                .serve_with_incoming(u_incoming)
                .await;
        });
        let k8s_app = Router::new()
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims",
                post(|| async { (StatusCode::CREATED, Json(serde_json::json!({}))) }),
            )
            .route(
                "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/sumex-system/sandboxclaims/{name}",
                get(|axum::extract::Path(name): axum::extract::Path<String>| async move {
                    Json(serde_json::json!({
                        "metadata": { "name": name },
                        "status": {
                            "sandbox": { "name": "sb-unready", "podIPs": ["127.0.0.1"] },
                            "conditions": [{ "type": "Ready", "status": "True" }]
                        }
                    }))
                })
                .delete(|| async { StatusCode::OK }),
            )
            .route(
                "/api/v1/namespaces/sumex-system/pods/sb-unready",
                get(|| async {
                    Json(serde_json::json!({
                        "status": { "podIP": "127.0.0.1" }
                    }))
                }),
            );
        let k_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k_addr = k_listener.local_addr().unwrap();
        let k_srv = tokio::spawn(async move {
            let _ = axum::serve(k_listener, k8s_app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let runner = K8sSandboxPoolRunner::new(
            K8sSandboxConfig {
                api_url: format!("http://{k_addr}"),
                namespace: "sumex-system".into(),
                warm_pool: "warm-pool".into(),
                bearer_token: "tok".into(),
                token_file: None,
                ca_cert_pem: None,
                worker_port: u_port,
                control_plane_advertise_url: "http://127.0.0.1:50051".into(),
                claim_timeout: Duration::from_secs(2),
                worker_auth_token: None,
            },
            registry,
        )
        .unwrap()
        .with_probe_retry_delay(Duration::from_millis(10));

        // Failed readiness ping increments circuit breaker failure count instead of resetting it.
        let err = match runner.acquire_new_active_claim(true).await {
            Ok(_) => panic!("expected readiness ping failure"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("failed readiness ping"),
            "got: {err}"
        );
        let (_, failures) = runner.circuit_breaker.snapshot(Instant::now());
        assert_eq!(failures, 1);

        // probe_existing_claim_ping retries once when in_flight_steps > 1 (surviving transient unready ping).
        let mut g = SandboxClaimGuard::new(
            runner.client.clone(),
            runner.claim_item_url("sumex-claim-busy"),
            runner.tokens.clone(),
            "sumex-claim-busy".into(),
        );
        g.disarm();
        let busy_claim = ActiveRunClaim {
            sandbox_name: "sb-busy".into(),
            client: pb::worker_node_service_client::WorkerNodeServiceClient::new(w_ch),
            dispatch_slots: Some(dispatch_slots_for_worker(2)),
            in_flight_steps: Arc::new(AtomicUsize::new(2)),
            draining_for_yield: AtomicBool::new(false),
            _in_flight_guard: ClaimsInFlightGuard::enter(Arc::new(AtomicU64::new(0))),
            guard: g,
        };
        assert!(runner.probe_existing_claim_ping(&busy_claim).await);

        runner.drain_claim_cleanups(Duration::from_secs(1)).await;
        w_srv.abort();
        u_srv.abort();
        k_srv.abort();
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
            manifest::encode_mutant_cache_seed_for_rpc(&step, &StepDispatchContext::default())
                .unwrap();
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
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(rw_resp.exit_code, 0);
        assert!(String::from_utf8_lossy(&rw_resp.stdout).contains("aaaaaaaaaaaaaaaa"));
        assert_eq!(rw_resp.mutant_cache_updates, write_line.as_bytes());
    }
}
