// SPDX-License-Identifier: Apache-2.0

use super::endpoint::*;
use super::k8s_lease_fairness::LeaseWaiter;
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

mod pool_b_claims_and_reaper;
mod pool_b_leases_fairness;
mod pool_b_leases_lifecycle;
mod registry_and_pressure;
mod tokens_and_security;
mod worker_and_l1_cas;

pub(super) async fn bind_loopback_pair() -> (TcpListener, TcpListener, u16) {
    for _ in 0..32 {
        let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = primary.local_addr().unwrap().port();
        match TcpListener::bind(std::net::SocketAddr::from(([127, 0, 0, 2], port))).await {
            Ok(secondary) => return (primary, secondary, port),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(err) => panic!("failed to bind 127.0.0.2:{port}: {err}"),
        }
    }
    panic!(
        "failed to allocate matching ephemeral port on 127.0.0.1 and 127.0.0.2 after 32 attempts"
    );
}

pub(super) fn mk_step(id: &str, cmd: Vec<&str>) -> StepSpec {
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
        concurrency: None,
        priority: sumex_core::StepPriority::Normal,
        cancel_on_wave_failure: false,
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    }
}

pub(super) async fn spawn_passive_worker(worker_id: &str, dir: &Path) -> u16 {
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

pub(super) fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
}
