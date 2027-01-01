// SPDX-License-Identifier: Apache-2.0

mod endpoint;
mod hash_ring;
mod hybrid;
mod k8s_circuit_breaker;
mod k8s_lease_fairness;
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
    MAX_REMOTE_STEP_TIMEOUT_MS, apply_grpc_endpoint_defaults, apply_grpc_server_defaults,
    configure_grpc_endpoint, configure_grpc_endpoint_with_tls, format_grpc_endpoint,
    format_http_endpoint, socket_addr_to_grpc_endpoint, socket_addr_to_http_endpoint,
    validate_grpc_endpoint_url, validate_k8s_api_url, validate_k8s_dns_label, validate_pod_ip,
    with_bearer_auth,
};
pub use hash_ring::ConsistentHashRing;
pub use hybrid::{
    HybridSpilloverConfig, HybridSpilloverRunner, K8sDualSandboxPoolRunner, TieredClusterRunner,
};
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
#[path = "cluster/tests_issue_114.rs"]
mod issue_114_outputs_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "cluster/tests_k8s_tokens/mod.rs"]
mod issue_112_k8s_token_tests;
