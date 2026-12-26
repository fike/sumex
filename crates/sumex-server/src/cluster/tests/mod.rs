// SPDX-License-Identifier: Apache-2.0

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
        blocking: true,
        on_demand: false,
        services: vec![],
        schedule: None,
    }
}

pub(super) struct PoolBMockRunner;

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

pub(super) struct HungWorkerNodeService;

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

mod hybrid_and_remote;
mod k8s_pool_b;
mod registry_and_ring;
mod worker_and_l1_cas;

pub(super) use hybrid_and_remote::{register_test_worker, wait_for_queued_steps};
