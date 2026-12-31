// SPDX-License-Identifier: Apache-2.0

use super::endpoint::{
    MAX_FETCH_RESPONSE_BYTES, MAX_SINGLE_FETCH_BLOB_BYTES, blob_chunk_wire_len,
    check_grpc_bearer_auth, validate_grpc_endpoint_url,
};
use super::hash_ring::ConsistentHashRing;
use super::l1_cas::{read_verified_blob_confined, strip_sha256_prefix};
use super::remote_runner::format_queue_timeout_error;
use crate::engine::pb;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use sumex_core::cas::unix_now_ms;
use sumex_core::{CasStore, StepSpec};
use sumex_runner::RunnerError;
use tokio::sync::Notify;
use tokio::time::Instant;
use tonic::{Request, Response, Status};
use tracing::info;

pub const POOL_A_MAX_SHORT_STEP_BYPASSES: u8 = 2;
pub const FAST_LANE_MAX_VCPUS: u32 = 2;
pub const FAST_LANE_MAX_MEMORY_MB: u32 = 2048;
pub const FAST_LANE_MAX_TIMEOUT_MS: u64 = 120_000;
pub const HEAVY_LANE_MIN_VCPUS: u32 = 4;
pub const HEAVY_LANE_MIN_MEMORY_MB: u32 = 4096;
pub const HEAVY_LANE_MIN_TIMEOUT_MS: u64 = 300_000;

/// CPU, memory, timeout, and priority demand declared by a `StepSpec` for weighted scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepResourceDemand {
    pub vcpus: u32,
    pub memory_mb: u32,
    pub timeout_ms: u64,
    pub priority: sumex_core::StepPriority,
}

impl Default for StepResourceDemand {
    fn default() -> Self {
        Self {
            vcpus: 1,
            memory_mb: 512,
            timeout_ms: 0,
            priority: sumex_core::StepPriority::Normal,
        }
    }
}

impl StepResourceDemand {
    pub fn from_step(step: &StepSpec) -> Self {
        Self {
            vcpus: u32::from(step.resources.vcpus).max(1),
            memory_mb: step.resources.memory_mb.max(1),
            timeout_ms: step.resources.timeout_ms,
            priority: step.priority,
        }
    }

    /// Classifies scheduling tier (`0` = fast/light lane, `1` = normal/legacy FIFO, `2` = heavy/low).
    pub fn scheduling_tier(self) -> u8 {
        match self.priority {
            sumex_core::StepPriority::High => 0,
            sumex_core::StepPriority::Low => 2,
            sumex_core::StepPriority::Normal => {
                if self.timeout_ms == 0 {
                    1
                } else if self.vcpus <= FAST_LANE_MAX_VCPUS
                    && self.memory_mb <= FAST_LANE_MAX_MEMORY_MB
                    && self.timeout_ms <= FAST_LANE_MAX_TIMEOUT_MS
                {
                    0
                } else if self.vcpus >= HEAVY_LANE_MIN_VCPUS
                    || self.memory_mb >= HEAVY_LANE_MIN_MEMORY_MB
                    || self.timeout_ms >= HEAVY_LANE_MIN_TIMEOUT_MS
                {
                    2
                } else {
                    1
                }
            }
        }
    }

    pub fn scheduling_key(self, ticket_id: u64) -> (u8, u64, u64) {
        (self.scheduling_tier(), self.timeout_ms, ticket_id)
    }
}

pub const PSI_CPU_CRITICAL: f64 = 75.0;
pub const PSI_CPU_SEVERE: f64 = 40.0;
pub const PSI_CPU_MODERATE: f64 = 20.0;
pub const PSI_IO_CRITICAL: f64 = 60.0;
pub const PSI_IO_SEVERE: f64 = 30.0;
pub const PSI_IO_MODERATE: f64 = 15.0;
pub const PSI_MEM_CRITICAL: f64 = 50.0;
pub const PSI_MEM_SEVERE: f64 = 25.0;
pub const PSI_MEM_MODERATE: f64 = 10.0;
pub const LOAD_RATIO_CRITICAL: f64 = 2.5;
pub const LOAD_RATIO_SEVERE: f64 = 1.5;
pub const LOAD_RATIO_MODERATE: f64 = 1.0;
pub const MEM_AVAIL_RATIO_CRITICAL: f64 = 0.05;
pub const MEM_AVAIL_RATIO_SEVERE: f64 = 0.10;
pub const MEM_AVAIL_RATIO_MODERATE: f64 = 0.20;
pub const DISK_USED_RATIO_CRITICAL: f64 = 0.95;
pub const DISK_USED_RATIO_SEVERE: f64 = 0.90;
pub const DISK_USED_RATIO_MODERATE: f64 = 0.85;
pub const HYSTERESIS_FACTOR: f64 = 0.85;
pub const MEM_AVAIL_RATIO_CRITICAL_RECOVER: f64 = 0.08;
pub const MEM_AVAIL_RATIO_SEVERE_RECOVER: f64 = 0.13;
pub const MEM_AVAIL_RATIO_MODERATE_RECOVER: f64 = 0.23;
pub const DISK_USED_RATIO_CRITICAL_RECOVER: f64 = 0.93;
pub const DISK_USED_RATIO_SEVERE_RECOVER: f64 = 0.88;
pub const DISK_USED_RATIO_MODERATE_RECOVER: f64 = 0.82;
pub const WORKER_TRANSPORT_FAILURE_THRESHOLD: u32 = 3;

/// Admission pressure tier with hysteresis support for worker slot shedding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum PressureTier {
    #[default]
    Normal,
    Moderate,
    Severe,
    Critical,
}

fn sanitize_non_negative(v: f64) -> f64 {
    if v.is_finite() && v >= 0.0 { v } else { 0.0 }
}

/// Sanitized host/container pressure telemetry reported by a remote worker heartbeat.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WorkerPressureSnapshot {
    pub psi_cpu_some_avg10: f64,
    pub psi_io_some_avg10: f64,
    pub psi_memory_some_avg10: f64,
    pub load_avg_1m: f64,
    pub mem_available_bytes: u64,
    pub mem_total_bytes: u64,
    pub disk_available_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_used_ratio: f64,
    pub cargo_target_bytes: u64,
    #[serde(default)]
    pub host_vcpus: u32,
}

impl WorkerPressureSnapshot {
    pub fn from_proto(raw: &pb::WorkerPressureTelemetry) -> Self {
        let disk_used_ratio = if raw.disk_total_bytes != 0 {
            let used = raw
                .disk_total_bytes
                .saturating_sub(raw.disk_available_bytes);
            (used as f64 / raw.disk_total_bytes as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        Self {
            psi_cpu_some_avg10: sanitize_non_negative(raw.psi_cpu_some_avg10),
            psi_io_some_avg10: sanitize_non_negative(raw.psi_io_some_avg10),
            psi_memory_some_avg10: sanitize_non_negative(raw.psi_memory_some_avg10),
            load_avg_1m: sanitize_non_negative(raw.load_avg_1m),
            mem_available_bytes: raw.mem_available_bytes,
            mem_total_bytes: raw.mem_total_bytes,
            disk_available_bytes: raw.disk_available_bytes,
            disk_total_bytes: raw.disk_total_bytes,
            disk_used_ratio,
            cargo_target_bytes: raw.cargo_target_bytes,
            host_vcpus: raw.host_vcpus,
        }
    }
}

#[derive(Clone, Copy)]
struct PressureThresholds {
    psi_cpu: f64,
    psi_io: f64,
    psi_mem: f64,
    load_ratio: f64,
    mem_avail_ratio: f64,
    disk_used_ratio: f64,
}

impl PressureThresholds {
    const fn hold(self, mem_recover: f64, disk_recover: f64) -> Self {
        Self {
            psi_cpu: self.psi_cpu * HYSTERESIS_FACTOR,
            psi_io: self.psi_io * HYSTERESIS_FACTOR,
            psi_mem: self.psi_mem * HYSTERESIS_FACTOR,
            load_ratio: self.load_ratio * HYSTERESIS_FACTOR,
            mem_avail_ratio: mem_recover,
            disk_used_ratio: disk_recover,
        }
    }
}

const CRITICAL_THRESHOLDS: PressureThresholds = PressureThresholds {
    psi_cpu: PSI_CPU_CRITICAL,
    psi_io: PSI_IO_CRITICAL,
    psi_mem: PSI_MEM_CRITICAL,
    load_ratio: LOAD_RATIO_CRITICAL,
    mem_avail_ratio: MEM_AVAIL_RATIO_CRITICAL,
    disk_used_ratio: DISK_USED_RATIO_CRITICAL,
};

const SEVERE_THRESHOLDS: PressureThresholds = PressureThresholds {
    psi_cpu: PSI_CPU_SEVERE,
    psi_io: PSI_IO_SEVERE,
    psi_mem: PSI_MEM_SEVERE,
    load_ratio: LOAD_RATIO_SEVERE,
    mem_avail_ratio: MEM_AVAIL_RATIO_SEVERE,
    disk_used_ratio: DISK_USED_RATIO_SEVERE,
};

const MODERATE_THRESHOLDS: PressureThresholds = PressureThresholds {
    psi_cpu: PSI_CPU_MODERATE,
    psi_io: PSI_IO_MODERATE,
    psi_mem: PSI_MEM_MODERATE,
    load_ratio: LOAD_RATIO_MODERATE,
    mem_avail_ratio: MEM_AVAIL_RATIO_MODERATE,
    disk_used_ratio: DISK_USED_RATIO_MODERATE,
};

fn exceeds_thresholds(
    p: &WorkerPressureSnapshot,
    load_ratio: f64,
    mem_avail_ratio: Option<f64>,
    t: PressureThresholds,
) -> bool {
    p.psi_cpu_some_avg10 >= t.psi_cpu
        || p.psi_io_some_avg10 >= t.psi_io
        || p.psi_memory_some_avg10 >= t.psi_mem
        || load_ratio >= t.load_ratio
        || mem_avail_ratio.is_some_and(|r| r <= t.mem_avail_ratio)
        || (p.disk_total_bytes != 0 && p.disk_used_ratio >= t.disk_used_ratio)
}

/// Computes dynamic admission slots (`0..=max_slots.max(1)`) and updated `PressureTier`
/// with hysteresis to prevent oscillation around pressure boundaries.
pub fn compute_effective_slots_with_hysteresis(
    max_slots: u32,
    capacity_vcpus: u32,
    pressure: Option<&WorkerPressureSnapshot>,
    prev_tier: PressureTier,
) -> (u32, PressureTier) {
    let cap = max_slots.max(1);
    let Some(p) = pressure else {
        return (cap, PressureTier::Normal);
    };

    let load_denom = p.host_vcpus.max(capacity_vcpus);
    let load_ratio = if load_denom != 0 {
        p.load_avg_1m / f64::from(load_denom)
    } else {
        0.0
    };
    let mem_avail_ratio = if p.mem_total_bytes != 0 {
        Some((p.mem_available_bytes as f64 / p.mem_total_bytes as f64).clamp(0.0, 1.0))
    } else {
        None
    };

    let critical_enter = exceeds_thresholds(p, load_ratio, mem_avail_ratio, CRITICAL_THRESHOLDS);
    let critical_hold = prev_tier >= PressureTier::Critical
        && exceeds_thresholds(
            p,
            load_ratio,
            mem_avail_ratio,
            CRITICAL_THRESHOLDS.hold(
                MEM_AVAIL_RATIO_CRITICAL_RECOVER,
                DISK_USED_RATIO_CRITICAL_RECOVER,
            ),
        );
    if critical_enter || critical_hold {
        return (0, PressureTier::Critical);
    }

    if cap <= 1 {
        return (1, PressureTier::Normal);
    }

    let severe_enter = exceeds_thresholds(p, load_ratio, mem_avail_ratio, SEVERE_THRESHOLDS);
    let severe_hold = prev_tier >= PressureTier::Severe
        && exceeds_thresholds(
            p,
            load_ratio,
            mem_avail_ratio,
            SEVERE_THRESHOLDS.hold(
                MEM_AVAIL_RATIO_SEVERE_RECOVER,
                DISK_USED_RATIO_SEVERE_RECOVER,
            ),
        );
    if severe_enter || severe_hold {
        return (1, PressureTier::Severe);
    }

    let moderate_enter = exceeds_thresholds(p, load_ratio, mem_avail_ratio, MODERATE_THRESHOLDS);
    let moderate_hold = prev_tier >= PressureTier::Moderate
        && exceeds_thresholds(
            p,
            load_ratio,
            mem_avail_ratio,
            MODERATE_THRESHOLDS.hold(
                MEM_AVAIL_RATIO_MODERATE_RECOVER,
                DISK_USED_RATIO_MODERATE_RECOVER,
            ),
        );
    if moderate_enter || moderate_hold {
        return ((cap / 2).max(1), PressureTier::Moderate);
    }

    (cap, PressureTier::Normal)
}

/// Computes dynamic admission slots for a worker in `0..=max_slots.max(1)` based on pressure telemetry.
pub fn compute_effective_slots(
    max_slots: u32,
    capacity_vcpus: u32,
    pressure: Option<&WorkerPressureSnapshot>,
) -> u32 {
    compute_effective_slots_with_hysteresis(
        max_slots,
        capacity_vcpus,
        pressure,
        PressureTier::Normal,
    )
    .0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkerPeerIdentity {
    pub(crate) tls_cert_sha256: Option<[u8; 32]>,
    pub(crate) remote_ip: Option<std::net::IpAddr>,
}

impl WorkerPeerIdentity {
    pub(crate) fn from_request<T>(req: &Request<T>) -> Option<Self> {
        let tls_cert_sha256 = req.peer_certs().and_then(|certs| {
            certs.first().map(|c| {
                let mut h = Sha256::new();
                h.update(c.as_ref());
                h.finalize().into()
            })
        });
        let remote_ip = req.remote_addr().map(|addr| addr.ip().to_canonical());
        (tls_cert_sha256.is_some() || remote_ip.is_some()).then_some(Self {
            tls_cert_sha256,
            remote_ip,
        })
    }

    pub(crate) fn matches(&self, caller: Option<&Self>) -> bool {
        let Some(caller) = caller else {
            return self.tls_cert_sha256.is_none();
        };
        if self.tls_cert_sha256.is_some() || caller.tls_cert_sha256.is_some() {
            return self.tls_cert_sha256 == caller.tls_cert_sha256;
        }
        if let (Some(stored_ip), Some(caller_ip)) = (self.remote_ip, caller.remote_ip)
            && !stored_ip.is_loopback()
            && !caller_ip.is_loopback()
        {
            return stored_ip == caller_ip;
        }
        true
    }
}

#[derive(Debug, Clone)]
pub struct WorkerInfo {
    pub worker_id: String,
    pub endpoint: String,
    pub pool: String,
    pub backend: String,
    pub max_slots: u32,
    pub effective_slots: u32,
    pub in_flight: u32,
    pub reported_active_slots: u32,
    pub capacity_vcpus: u32,
    pub used_vcpus: u32,
    pub capacity_memory_mb: u32,
    pub used_memory_mb: u32,
    pub l1_cached_blobs: u64,
    pub pressure: Option<WorkerPressureSnapshot>,
    pub pressure_tier: PressureTier,
    pub last_seen_unix_ms: u64,
    pub(super) peer_identity: Option<WorkerPeerIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerStatusDto {
    pub worker_id: String,
    pub endpoint: String,
    pub pool: String,
    pub backend: String,
    pub max_slots: u32,
    pub effective_slots: u32,
    pub in_flight: u32,
    pub capacity_vcpus: u32,
    pub used_vcpus: u32,
    pub capacity_memory_mb: u32,
    pub used_memory_mb: u32,
    pub l1_cached_blobs: u64,
    pub pressure: Option<WorkerPressureSnapshot>,
    pub age_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStatusSnapshot {
    pub queued_steps: u64,
    pub total_workers: usize,
    pub total_slots: u32,
    pub effective_slots: u32,
    pub in_flight_slots: u32,
    pub total_vcpus: u32,
    pub used_vcpus: u32,
    pub total_memory_mb: u32,
    pub used_memory_mb: u32,
    pub workers: Vec<WorkerStatusDto>,
}

pub(super) struct WorkspaceBlobSource {
    pub(super) workspace_root: Option<PathBuf>,
    pub(super) files_by_hash: HashMap<String, PathBuf>,
}

pub(super) struct ActiveLease {
    pub(super) worker_id: String,
    pub(super) generation: u64,
    pub(super) vcpus: u32,
    pub(super) memory_mb: u32,
}

pub(super) struct WorkerGenerationState {
    pub(super) generation: u64,
    pub(super) endpoint: String,
    pub(super) boot_nonce: String,
    pub(super) l1_cached_blobs: u64,
    pub(super) pressure: Option<WorkerPressureSnapshot>,
    pub(super) pressure_tier: PressureTier,
    pub(super) reported_active_slots: u32,
    pub(super) consecutive_transport_failures: u32,
}

pub(super) struct WorkerPoolState {
    pub(super) workers: HashMap<String, WorkerInfo>,
    pub(super) worker_generations: HashMap<String, WorkerGenerationState>,
    pub(super) active_leases: HashMap<u64, ActiveLease>,
    pub(super) next_generation: u64,
    pub(super) next_lease_id: u64,
}

impl WorkerPoolState {
    pub(super) fn new() -> Self {
        Self {
            workers: HashMap::new(),
            worker_generations: HashMap::new(),
            active_leases: HashMap::new(),
            next_generation: 1,
            next_lease_id: 1,
        }
    }

    pub(super) fn prune_idle_generations(&mut self) {
        let workers = &self.workers;
        let active_leases = &self.active_leases;
        self.worker_generations.retain(|wid, _| {
            workers.contains_key(wid) || active_leases.values().any(|l| l.worker_id == *wid)
        });
    }

    pub(super) fn prune_expired(&mut self, now: u64, ttl: u64) -> bool {
        let prev = self.workers.len();
        self.workers
            .retain(|_, w| now.saturating_sub(w.last_seen_unix_ms) <= ttl);
        let evicted = self.workers.len() < prev;
        if evicted {
            self.prune_idle_generations();
        }
        evicted
    }

    pub(super) fn reserved_for(&self, worker_id: &str, generation: u64) -> (u32, u32, u32) {
        self.active_leases
            .values()
            .fold((0u32, 0u32, 0u32), |(slots, vcpus, mem), lease| {
                if lease.worker_id == worker_id && lease.generation == generation {
                    (
                        slots.saturating_add(1),
                        vcpus.saturating_add(lease.vcpus),
                        mem.saturating_add(lease.memory_mb),
                    )
                } else {
                    (slots, vcpus, mem)
                }
            })
    }
}

pub(super) enum AcquireWaitMode {
    Bounded(Duration),
    Queued {
        no_worker_timeout: Duration,
        max_queue_wait: Option<Duration>,
    },
}

pub(super) struct QueuedWaiter {
    pub(super) ticket_id: u64,
    pub(super) pool: String,
    pub(super) demand: StepResourceDemand,
    pub(super) bypass_count: u8,
    pub(super) excluded_workers: HashSet<String>,
}

/// Control-plane registry tracking remote workers, active run workspaces, and queued demand.
pub struct WorkerRegistry {
    pub(super) heartbeat_ttl_ms: u64,
    pub(super) state: Mutex<WorkerPoolState>,
    pub(super) active_workspaces: RwLock<HashMap<String, WorkspaceBlobSource>>,
    pub(super) cas: CasStore,
    pub(super) queued_steps: AtomicU64,
    pub(super) slot_notify: Notify,
    pub(super) wait_queue: Mutex<VecDeque<QueuedWaiter>>,
    pub(super) next_waiter_id: AtomicU64,
    pub(super) topology_version: AtomicU64,
}

impl WorkerRegistry {
    pub fn new(cas: CasStore, heartbeat_ttl_ms: u64) -> Self {
        Self {
            heartbeat_ttl_ms: heartbeat_ttl_ms.max(1_000),
            state: Mutex::new(WorkerPoolState::new()),
            active_workspaces: RwLock::new(HashMap::new()),
            cas,
            queued_steps: AtomicU64::new(0),
            slot_notify: Notify::new(),
            wait_queue: Mutex::new(VecDeque::new()),
            next_waiter_id: AtomicU64::new(1),
            topology_version: AtomicU64::new(0),
        }
    }

    pub fn register_worker(&self, req: &pb::RegisterWorkerRequest) {
        let _ = self.register_worker_with_peer(req, None);
    }

    pub(crate) fn register_worker_with_peer(
        &self,
        req: &pb::RegisterWorkerRequest,
        peer: Option<WorkerPeerIdentity>,
    ) -> Result<(), Status> {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let pool = if req.pool.trim().is_empty() {
            "warm".to_string()
        } else {
            req.pool.trim().to_string()
        };
        let max_slots = req.max_slots.max(1);
        let capacity_vcpus = if req.capacity_vcpus == 0 {
            max_slots
        } else {
            req.capacity_vcpus
        };
        let capacity_memory_mb = if req.capacity_memory_mb == 0 {
            max_slots.saturating_mul(2048)
        } else {
            req.capacity_memory_mb
        };
        let mut topology_changed = false;
        let should_notify = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.prune_expired(now, ttl) {
                topology_changed = true;
            }
            if let Some(existing) = state.workers.get(&req.worker_id)
                && let Some(ref existing_peer) = existing.peer_identity
                && !existing_peer.matches(peer.as_ref())
            {
                return Err(Status::permission_denied(
                    "worker_id is already registered by a different peer identity",
                ));
            }
            let prev_available = state
                .workers
                .get(&req.worker_id)
                .filter(|w| w.pool == pool)
                .map(|w| {
                    w.effective_slots
                        .saturating_sub(w.in_flight.max(w.reported_active_slots))
                })
                .unwrap_or(0);
            let (
                generation,
                preserved_l1,
                preserved_pressure,
                preserved_tier,
                preserved_reported_active,
            ) = match state.worker_generations.get(&req.worker_id) {
                Some(prev)
                    if !req.boot_nonce.is_empty()
                        && prev.endpoint == req.endpoint
                        && prev.boot_nonce == req.boot_nonce =>
                {
                    let (l1, pressure, tier, reported_active) =
                        match state.workers.get(&req.worker_id) {
                            Some(w) => (
                                w.l1_cached_blobs,
                                w.pressure.clone().or_else(|| prev.pressure.clone()),
                                w.pressure_tier,
                                w.reported_active_slots,
                            ),
                            None => (
                                prev.l1_cached_blobs,
                                prev.pressure.clone(),
                                prev.pressure_tier,
                                prev.reported_active_slots,
                            ),
                        };
                    (prev.generation, l1, pressure, tier, reported_active)
                }
                Some(prev) => {
                    let prev_gen = prev.generation;
                    topology_changed = true;
                    state
                        .active_leases
                        .retain(|_, l| !(l.worker_id == req.worker_id && l.generation == prev_gen));
                    let next_gen = state.next_generation;
                    state.next_generation = state.next_generation.saturating_add(1);
                    (next_gen, 0, None, PressureTier::Normal, 0)
                }
                None => {
                    if state.workers.contains_key(&req.worker_id) {
                        topology_changed = true;
                    }
                    let next_gen = state.next_generation;
                    state.next_generation = state.next_generation.saturating_add(1);
                    (next_gen, 0, None, PressureTier::Normal, 0)
                }
            };
            let preserved_failures = 0;
            let (in_flight, used_vcpus, used_memory_mb) =
                state.reserved_for(&req.worker_id, generation);
            let (effective_slots, pressure_tier) = compute_effective_slots_with_hysteresis(
                max_slots,
                capacity_vcpus,
                preserved_pressure.as_ref(),
                preserved_tier,
            );
            let new_available =
                effective_slots.saturating_sub(in_flight.max(preserved_reported_active));
            let info = WorkerInfo {
                worker_id: req.worker_id.clone(),
                endpoint: req.endpoint.clone(),
                pool,
                backend: req.backend.clone(),
                max_slots,
                effective_slots,
                in_flight,
                reported_active_slots: preserved_reported_active,
                capacity_vcpus,
                used_vcpus,
                capacity_memory_mb,
                used_memory_mb,
                l1_cached_blobs: preserved_l1,
                pressure: preserved_pressure.clone(),
                pressure_tier,
                last_seen_unix_ms: now,
                peer_identity: peer,
            };
            state.workers.insert(req.worker_id.clone(), info);
            state.worker_generations.insert(
                req.worker_id.clone(),
                WorkerGenerationState {
                    generation,
                    endpoint: req.endpoint.clone(),
                    boot_nonce: req.boot_nonce.clone(),
                    l1_cached_blobs: preserved_l1,
                    pressure: preserved_pressure,
                    pressure_tier,
                    reported_active_slots: preserved_reported_active,
                    consecutive_transport_failures: preserved_failures,
                },
            );
            new_available > prev_available
        };
        if topology_changed {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        if should_notify {
            self.slot_notify.notify_waiters();
        }
        Ok(())
    }

    pub fn heartbeat(&self, req: &pb::HeartbeatRequest) -> bool {
        self.heartbeat_with_peer(req, None).unwrap_or(false)
    }

    pub(crate) fn heartbeat_with_peer(
        &self,
        req: &pb::HeartbeatRequest,
        peer: Option<WorkerPeerIdentity>,
    ) -> Result<bool, Status> {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let (found, capacity_increased) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.prune_expired(now, ttl) {
                self.topology_version.fetch_add(1, Ordering::Release);
            }
            if let Some(w) = state.workers.get_mut(&req.worker_id) {
                if let Some(ref existing_peer) = w.peer_identity
                    && !existing_peer.matches(peer.as_ref())
                {
                    return Err(Status::permission_denied(
                        "heartbeat peer identity does not match registered worker",
                    ));
                }
                let prev_available = w
                    .effective_slots
                    .saturating_sub(w.in_flight.max(w.reported_active_slots));
                w.l1_cached_blobs = req.l1_cached_blobs;
                w.last_seen_unix_ms = now;
                w.reported_active_slots = req.active_slots;
                if let Some(ref raw_pressure) = req.pressure {
                    w.pressure = Some(WorkerPressureSnapshot::from_proto(raw_pressure));
                }
                let (eff_slots, next_tier) = compute_effective_slots_with_hysteresis(
                    w.max_slots,
                    w.capacity_vcpus,
                    w.pressure.as_ref(),
                    w.pressure_tier,
                );
                w.effective_slots = eff_slots;
                w.pressure_tier = next_tier;
                let new_available = w
                    .effective_slots
                    .saturating_sub(w.in_flight.max(w.reported_active_slots));
                let pressure_copy = w.pressure.clone();
                if let Some(gen_state) = state.worker_generations.get_mut(&req.worker_id) {
                    gen_state.l1_cached_blobs = req.l1_cached_blobs;
                    gen_state.pressure = pressure_copy;
                    gen_state.pressure_tier = next_tier;
                    gen_state.reported_active_slots = req.active_slots;
                    gen_state.consecutive_transport_failures = 0;
                }
                (true, new_available > prev_available)
            } else {
                (false, false)
            }
        };
        if found && capacity_increased {
            self.slot_notify.notify_waiters();
        }
        Ok(found)
    }

    /// Records a transient transport failure for `(worker_id, generation)` and evicts the worker
    /// once consecutive failures reach [`WORKER_TRANSPORT_FAILURE_THRESHOLD`].
    pub fn record_worker_transport_failure(&self, worker_id: &str, generation: u64) -> bool {
        let evicted = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(gen_state) = state.worker_generations.get_mut(worker_id) else {
                return false;
            };
            if gen_state.generation != generation {
                return false;
            }
            gen_state.consecutive_transport_failures =
                gen_state.consecutive_transport_failures.saturating_add(1);
            if gen_state.consecutive_transport_failures < WORKER_TRANSPORT_FAILURE_THRESHOLD {
                return false;
            }
            let removed = state.workers.remove(worker_id).is_some();
            if removed {
                state.prune_idle_generations();
            }
            removed
        };
        if evicted {
            self.topology_version.fetch_add(1, Ordering::Release);
            self.slot_notify.notify_waiters();
        }
        evicted
    }

    /// Clears the consecutive transport failure counter for `(worker_id, generation)`.
    pub fn reset_worker_transport_failures(&self, worker_id: &str, generation: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(gen_state) = state.worker_generations.get_mut(worker_id)
            && gen_state.generation == generation
        {
            gen_state.consecutive_transport_failures = 0;
        }
    }

    /// Returns `true` when at least one active worker in `pool` is not in `excluded`.
    pub(super) fn has_other_active_worker(&self, pool: &str, excluded: &HashSet<String>) -> bool {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.prune_expired(now, ttl) {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        state
            .workers
            .values()
            .any(|w| (pool == "*" || w.pool == pool) && !excluded.contains(&w.worker_id))
    }

    pub fn deregister_worker(&self, worker_id: &str) -> bool {
        self.deregister_worker_with_guard(worker_id, None)
    }

    pub(crate) fn deregister_worker_with_peer(
        &self,
        worker_id: &str,
        peer: Option<WorkerPeerIdentity>,
    ) -> Result<bool, Status> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = state.workers.get(worker_id)
            && let Some(ref existing_peer) = existing.peer_identity
            && !existing_peer.matches(peer.as_ref())
        {
            return Err(Status::permission_denied(
                "deregister peer identity does not match registered worker",
            ));
        }
        let removed = state.workers.remove(worker_id).is_some();
        if removed {
            state.prune_idle_generations();
        }
        drop(state);
        if removed {
            self.topology_version.fetch_add(1, Ordering::Release);
            self.slot_notify.notify_waiters();
        }
        Ok(removed)
    }

    /// Deregisters `worker_id` only if its active registration generation matches `generation`,
    /// preventing stale RPC failures from evicting a newer worker generation.
    pub fn deregister_worker_if_generation(&self, worker_id: &str, generation: u64) -> bool {
        self.deregister_worker_with_guard(worker_id, Some(generation))
    }

    pub(super) fn deregister_worker_with_guard(
        &self,
        worker_id: &str,
        expected_generation: Option<u64>,
    ) -> bool {
        let removed = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(expected_gen) = expected_generation
                && state
                    .worker_generations
                    .get(worker_id)
                    .map(|g| g.generation)
                    != Some(expected_gen)
            {
                return false;
            }
            let removed = state.workers.remove(worker_id).is_some();
            if removed {
                state.prune_idle_generations();
            }
            removed
        };
        if removed {
            self.topology_version.fetch_add(1, Ordering::Release);
            self.slot_notify.notify_waiters();
        }
        removed
    }

    pub fn register_workspace(
        self: &Arc<Self>,
        token: String,
        files_by_hash: HashMap<String, PathBuf>,
    ) -> WorkspaceGuard {
        self.register_workspace_inner(token, None, files_by_hash)
    }

    pub fn register_workspace_confined(
        self: &Arc<Self>,
        token: String,
        workspace_root: &Path,
        files_by_hash: HashMap<String, PathBuf>,
    ) -> WorkspaceGuard {
        let canon_root =
            std::fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
        let normalized: HashMap<String, PathBuf> = files_by_hash
            .into_iter()
            .map(|(k, v)| {
                let rel = v
                    .strip_prefix(workspace_root)
                    .or_else(|_| v.strip_prefix(&canon_root))
                    .map(Path::to_path_buf)
                    .unwrap_or(v);
                (k, rel)
            })
            .collect();
        self.register_workspace_inner(token, Some(canon_root), normalized)
    }

    pub(super) fn register_workspace_inner(
        self: &Arc<Self>,
        token: String,
        workspace_root: Option<PathBuf>,
        files_by_hash: HashMap<String, PathBuf>,
    ) -> WorkspaceGuard {
        let normalized: HashMap<String, PathBuf> = files_by_hash
            .into_iter()
            .map(|(k, v)| (strip_sha256_prefix(&k).to_ascii_lowercase(), v))
            .collect();
        if let Ok(mut guard) = self.active_workspaces.write() {
            guard.insert(
                token.clone(),
                WorkspaceBlobSource {
                    workspace_root,
                    files_by_hash: normalized,
                },
            );
        }
        WorkspaceGuard {
            registry: self.clone(),
            token,
        }
    }

    pub async fn fetch_blobs(
        &self,
        workspace_token: &str,
        digests: &[String],
    ) -> Result<Vec<pb::BlobChunk>, Status> {
        self.fetch_blobs_with_budget(workspace_token, digests, MAX_FETCH_RESPONSE_BYTES)
            .await
    }

    pub(super) async fn fetch_blobs_with_budget(
        &self,
        workspace_token: &str,
        digests: &[String],
        max_response_bytes: usize,
    ) -> Result<Vec<pb::BlobChunk>, Status> {
        if workspace_token.trim().is_empty() {
            return Err(Status::permission_denied(
                "invalid or expired workspace_token",
            ));
        }

        let mut normalized_digests = Vec::with_capacity(digests.len());
        let mut seen = HashSet::with_capacity(digests.len());
        for digest in digests {
            let hex = sumex_core::cas::validate_sha256_hex(digest)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            if seen.insert(hex.clone()) {
                normalized_digests.push(hex);
            }
        }

        let (ws_root, paths): (Option<PathBuf>, Vec<(String, PathBuf)>) = {
            let guard = self
                .active_workspaces
                .read()
                .map_err(|_| Status::internal("workspace registry lock poisoned"))?;
            let source = guard
                .get(workspace_token)
                .ok_or_else(|| Status::permission_denied("invalid or expired workspace_token"))?;
            let mut resolved = Vec::with_capacity(normalized_digests.len());
            for hex in normalized_digests {
                let path = source.files_by_hash.get(&hex).cloned().ok_or_else(|| {
                    Status::not_found(format!("digest '{hex}' is not authorized for workspace"))
                })?;
                resolved.push((hex, path));
            }
            (source.workspace_root.clone(), resolved)
        };

        let mut chunks = Vec::new();
        let mut used_bytes = 0usize;
        for (hex_digest, path) in paths {
            let ws_root_clone = ws_root.clone();
            let expected_hex = hex_digest.clone();
            let maybe_bytes = tokio::task::spawn_blocking(move || {
                read_verified_blob_confined(
                    ws_root_clone,
                    path,
                    &expected_hex,
                    MAX_SINGLE_FETCH_BLOB_BYTES,
                )
            })
            .await
            .map_err(|_| Status::internal("FetchBlobs read task failed"))??;

            let bytes = match maybe_bytes {
                Some(data) => data,
                None => self
                    .cas
                    .get_blob(&format!("sha256:{hex_digest}"))
                    .await
                    .map_err(|e| Status::not_found(e.to_string()))?,
            };
            let chunk = pb::BlobChunk {
                sha256: hex_digest,
                data: bytes,
            };
            let wire_len = blob_chunk_wire_len(&chunk);
            if wire_len > MAX_SINGLE_FETCH_BLOB_BYTES {
                return Err(Status::resource_exhausted(format!(
                    "blob '{}' ({} bytes) exceeds unary FetchBlobs limit",
                    chunk.sha256,
                    chunk.data.len()
                )));
            }
            if !chunks.is_empty() && used_bytes.saturating_add(wire_len) > max_response_bytes {
                break;
            }
            used_bytes = used_bytes.saturating_add(wire_len);
            chunks.push(chunk);
        }
        Ok(chunks)
    }

    pub(super) fn worker_load_milli(w: &WorkerInfo) -> u64 {
        let occupied_slots = w.in_flight.max(w.reported_active_slots);
        let slot_load = (u64::from(occupied_slots) * 1024) / u64::from(w.effective_slots.max(1));
        let cpu_load = (u64::from(w.used_vcpus) * 1024) / u64::from(w.capacity_vcpus.max(1));
        let mem_load =
            (u64::from(w.used_memory_mb) * 1024) / u64::from(w.capacity_memory_mb.max(1));
        slot_load.max(cpu_load).max(mem_load)
    }

    #[cfg(test)]
    pub(super) fn try_reserve_resources(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
    ) -> Option<WorkerSlotLease> {
        let empty = HashSet::new();
        self.try_reserve_resources_excluding(pool, repo_id, demand, &empty)
    }

    pub(super) fn try_reserve_resources_excluding(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        excluded_workers: &HashSet<String>,
    ) -> Option<WorkerSlotLease> {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.prune_expired(now, ttl) {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        self.try_reserve_resources_inner(&mut state, pool, repo_id, demand, None, excluded_workers)
    }

    pub(super) fn evaluate_worker_fit(
        w: &WorkerInfo,
        demand: StepResourceDemand,
    ) -> Option<(u8, u32, u32)> {
        let req_vcpus = demand.vcpus.max(1);
        let req_mem = demand.memory_mb.max(1);
        let occupied_slots = w.in_flight.max(w.reported_active_slots);
        if occupied_slots >= w.effective_slots {
            return None;
        }
        let fits_vcpu = w.used_vcpus.saturating_add(req_vcpus) <= w.capacity_vcpus;
        let fits_mem = w.used_memory_mb.saturating_add(req_mem) <= w.capacity_memory_mb;
        if fits_vcpu && fits_mem {
            Some((0u8, req_vcpus, req_mem))
        } else if occupied_slots == 0 && w.used_vcpus == 0 && w.used_memory_mb == 0 {
            // `fits_vcpu && fits_mem` is already false while usage is zero, so the step exceeds
            // this worker's advertised capacity: run exclusively on an idle worker to avoid
            // deadlock while preferring larger workers (`oversized_penalty == 0`) when available.
            Some((1u8, w.capacity_vcpus, w.capacity_memory_mb))
        } else {
            None
        }
    }

    pub(super) fn try_reserve_resources_inner(
        self: &Arc<Self>,
        state: &mut WorkerPoolState,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        exclude_worker: Option<&str>,
        excluded_workers: &HashSet<String>,
    ) -> Option<WorkerSlotLease> {
        let pool_ids: Vec<String> = state
            .workers
            .values()
            .filter(|w| pool == "*" || w.pool == pool)
            .filter(|w| exclude_worker != Some(w.worker_id.as_str()))
            .filter(|w| !excluded_workers.contains(&w.worker_id))
            .map(|w| w.worker_id.clone())
            .collect();
        if pool_ids.is_empty() {
            return None;
        }

        let ring = ConsistentHashRing::rebuild(&pool_ids);
        let candidates = ring.preference_order(repo_id);

        let chosen = candidates
            .into_iter()
            .enumerate()
            .filter_map(|(rank, wid)| {
                let w = state.workers.get(&wid)?;
                let (oversized_penalty, res_vcpus, res_mem) = Self::evaluate_worker_fit(w, demand)?;
                let load_milli = Self::worker_load_milli(w);
                Some((oversized_penalty, load_milli, rank, wid, res_vcpus, res_mem))
            })
            .min_by_key(|(oversized, load_milli, rank, ..)| (*oversized, *load_milli, *rank));

        if let Some((_, _, _, wid, res_vcpus, res_mem)) = chosen {
            let endpoint = {
                let w = state.workers.get_mut(&wid)?;
                w.in_flight = w.in_flight.saturating_add(1);
                w.used_vcpus = w.used_vcpus.saturating_add(res_vcpus);
                w.used_memory_mb = w.used_memory_mb.saturating_add(res_mem);
                w.endpoint.clone()
            };
            let generation = state
                .worker_generations
                .get(&wid)
                .map(|g| g.generation)
                .unwrap_or(0);
            let lease_id = state.next_lease_id;
            state.next_lease_id = state.next_lease_id.saturating_add(1);
            state.active_leases.insert(
                lease_id,
                ActiveLease {
                    worker_id: wid.clone(),
                    generation,
                    vcpus: res_vcpus,
                    memory_mb: res_mem,
                },
            );
            return Some(WorkerSlotLease {
                registry: self.clone(),
                lease_id,
                generation,
                worker_id: wid,
                endpoint,
                reserved_vcpus: res_vcpus,
                reserved_memory_mb: res_mem,
            });
        }
        None
    }

    pub(super) fn pools_match(a: &str, b: &str) -> bool {
        a == b || a == "*" || b == "*"
    }

    pub(super) fn select_next_pool_waiter_ticket(
        queue: &VecDeque<QueuedWaiter>,
        pool: &str,
    ) -> Option<u64> {
        let oldest = queue.iter().find(|w| Self::pools_match(&w.pool, pool))?;
        if oldest.bypass_count >= POOL_A_MAX_SHORT_STEP_BYPASSES {
            return Some(oldest.ticket_id);
        }
        queue
            .iter()
            .filter(|w| Self::pools_match(&w.pool, pool))
            .min_by_key(|w| w.demand.scheduling_key(w.ticket_id))
            .map(|w| w.ticket_id)
    }

    pub(super) fn claim_pool_waiter_ticket(
        queue: &mut VecDeque<QueuedWaiter>,
        claimed_ticket: u64,
        pool: &str,
    ) {
        let Some(pos) = queue.iter().position(|w| w.ticket_id == claimed_ticket) else {
            return;
        };
        for entry in queue.iter_mut().take(pos) {
            if Self::pools_match(&entry.pool, pool) {
                entry.bypass_count = entry.bypass_count.saturating_add(1);
            }
        }
        queue.remove(pos);
    }

    /// Reserves capacity for a queued waiter while preserving lock order (`wait_queue` -> `state`).
    /// Applies bounded fast-lane / SJF ordering with anti-starvation bypass caps. On pools with
    /// `>= 2` healthy workers, reserves only the single least-loaded worker for a waiting head
    /// when it is oversized or strictly lower-priority and currently unplaceable, so faster steps
    /// behind it can backfill onto the remaining workers without starving the head waiter.
    pub(super) fn try_reserve_for_waiter(
        self: &Arc<Self>,
        ticket_id: u64,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        excluded_workers: &HashSet<String>,
    ) -> Option<WorkerSlotLease> {
        let mut q = self
            .wait_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let selected_ticket = Self::select_next_pool_waiter_ticket(&q, pool)?;
        let selected_head = q.iter().find(|w| w.ticket_id == selected_ticket)?;
        let head_pool = selected_head.pool.clone();
        let head_demand = selected_head.demand;
        let head_bypass_count = selected_head.bypass_count;
        let head_excluded = selected_head.excluded_workers.clone();

        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.prune_expired(now, ttl) {
            self.topology_version.fetch_add(1, Ordering::Release);
        }

        if selected_ticket == ticket_id {
            let lease = self.try_reserve_resources_inner(
                &mut state,
                pool,
                repo_id,
                demand,
                None,
                excluded_workers,
            )?;
            Self::claim_pool_waiter_ticket(&mut q, ticket_id, pool);
            return Some(lease);
        }

        // If the head waiter excluded specific workers (e.g., transport retry), allow waiters
        // behind it to backfill onto those head-excluded workers without starving the head.
        if !head_excluded.is_empty() {
            let mut backfill_excluded = excluded_workers.clone();
            for wid in state.workers.keys() {
                if !head_excluded.contains(wid) {
                    backfill_excluded.insert(wid.clone());
                }
            }
            if let Some(lease) = self.try_reserve_resources_inner(
                &mut state,
                pool,
                repo_id,
                demand,
                None,
                &backfill_excluded,
            ) {
                Self::claim_pool_waiter_ticket(&mut q, ticket_id, pool);
                return Some(lease);
            }
        }

        let head_vcpus = head_demand.vcpus.max(1);
        let head_mem = head_demand.memory_mb.max(1);
        let head_pool_workers: Vec<&WorkerInfo> = state
            .workers
            .values()
            .filter(|w| head_pool == "*" || w.pool == head_pool)
            .collect();
        if head_pool_workers.len() < 2 {
            return None;
        }
        let head_is_oversized = head_pool_workers
            .iter()
            .all(|w| w.capacity_vcpus < head_vcpus || w.capacity_memory_mb < head_mem);
        let req_vcpus = demand.vcpus.max(1);
        let req_mem = demand.memory_mb.max(1);
        let waiter_fits_somewhere = state
            .workers
            .values()
            .filter(|w| pool == "*" || w.pool == pool)
            .any(|w| w.capacity_vcpus >= req_vcpus && w.capacity_memory_mb >= req_mem);
        let head_can_fit_now = head_pool_workers
            .iter()
            .any(|w| Self::evaluate_worker_fit(w, head_demand).is_some());
        let allow_intra_tier0_backfill = demand.scheduling_tier() == 0
            && head_demand.scheduling_tier() == 0
            && head_bypass_count < POOL_A_MAX_SHORT_STEP_BYPASSES
            && !head_can_fit_now
            && (req_vcpus < head_vcpus || req_mem < head_mem);
        let allow_fast_lane_backfill = (demand.scheduling_tier() < head_demand.scheduling_tier()
            && !head_can_fit_now)
            || allow_intra_tier0_backfill;
        if !(head_is_oversized && waiter_fits_somewhere) && !allow_fast_lane_backfill {
            return None;
        }

        let reserved_worker_id = head_pool_workers
            .iter()
            .min_by_key(|w| {
                (
                    w.in_flight.max(w.reported_active_slots),
                    Self::worker_load_milli(w),
                    w.worker_id.as_str(),
                )
            })
            .map(|w| w.worker_id.clone())?;
        let lease = self.try_reserve_resources_inner(
            &mut state,
            pool,
            repo_id,
            demand,
            Some(&reserved_worker_id),
            excluded_workers,
        )?;
        Self::claim_pool_waiter_ticket(&mut q, ticket_id, pool);
        Some(lease)
    }

    /// Reserves on the fast path only when no matching waiter is already queued, preventing
    /// newly arriving steps from starving queued waiters.
    pub(super) fn try_reserve_fast_path(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        excluded_workers: &HashSet<String>,
    ) -> Option<WorkerSlotLease> {
        let q = self
            .wait_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if q.iter().any(|w| Self::pools_match(&w.pool, pool)) {
            return None;
        }
        self.try_reserve_resources_excluding(pool, repo_id, demand, excluded_workers)
    }

    pub(super) async fn acquire_worker_resources_with_bounds(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        mode: AcquireWaitMode,
        excluded_workers: &HashSet<String>,
    ) -> Result<WorkerSlotLease, RunnerError> {
        if let Some(lease) = self.try_reserve_fast_path(pool, repo_id, demand, excluded_workers) {
            return Ok(lease);
        }

        let queue_guard = QueueWaiterGuard::enter(self, pool, demand, excluded_workers);
        let (bounded_deadline, no_worker_timeout, queue_deadline, max_queue_wait) = match mode {
            AcquireWaitMode::Bounded(timeout) => {
                (Some(Instant::now() + timeout), timeout, None, None)
            }
            AcquireWaitMode::Queued {
                no_worker_timeout,
                max_queue_wait,
            } => (
                None,
                no_worker_timeout,
                max_queue_wait.map(|d| Instant::now() + d),
                max_queue_wait,
            ),
        };
        let mut no_worker_since: Option<Instant> = None;

        loop {
            let notified = self.slot_notify.notified();
            tokio::pin!(notified);
            // Register with Notify before checking queue head / capacity so wakeups are never lost.
            notified.as_mut().enable();

            if let Some(lease) = self.try_reserve_for_waiter(
                queue_guard.ticket_id,
                pool,
                repo_id,
                demand,
                excluded_workers,
            ) {
                drop(queue_guard);
                return Ok(lease);
            }

            let wait_for = if let Some(deadline) = bounded_deadline {
                let now = Instant::now();
                if now >= deadline {
                    return Err(RunnerError::Remote(format!(
                        "no ready worker available in pool '{pool}' within {}ms",
                        no_worker_timeout.as_millis()
                    )));
                }
                (deadline - now).min(Duration::from_millis(200))
            } else {
                let active_workers = self.active_worker_count(pool);
                let now = Instant::now();
                let no_worker_remaining = if active_workers > 0 {
                    no_worker_since = None;
                    None
                } else {
                    let since = *no_worker_since.get_or_insert(now);
                    let elapsed = now.saturating_duration_since(since);
                    if elapsed >= no_worker_timeout {
                        return Err(RunnerError::Remote(format!(
                            "no ready worker available in pool '{pool}' within {}ms (0 healthy workers registered)",
                            no_worker_timeout.as_millis()
                        )));
                    }
                    Some(no_worker_timeout - elapsed)
                };

                let queue_remaining = if let Some(q_deadline) = queue_deadline {
                    if now >= q_deadline {
                        return Err(format_queue_timeout_error(
                            pool,
                            max_queue_wait.unwrap_or_default(),
                            active_workers,
                            self.queued_steps.load(Ordering::Acquire),
                        ));
                    }
                    Some(q_deadline - now)
                } else {
                    None
                };

                [
                    Some(Duration::from_millis(200)),
                    no_worker_remaining,
                    queue_remaining,
                ]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(Duration::from_millis(200))
            };

            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(wait_for) => {}
            }
        }
    }

    pub async fn acquire_worker_slot(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        timeout: Duration,
    ) -> Result<WorkerSlotLease, RunnerError> {
        self.acquire_worker_resources(pool, repo_id, StepResourceDemand::default(), timeout)
            .await
    }

    /// Acquires worker capacity in FIFO order, failing if unavailable within `timeout`.
    pub async fn acquire_worker_resources(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        timeout: Duration,
    ) -> Result<WorkerSlotLease, RunnerError> {
        let empty = HashSet::new();
        self.acquire_worker_resources_with_bounds(
            pool,
            repo_id,
            demand,
            AcquireWaitMode::Bounded(timeout),
            &empty,
        )
        .await
    }

    /// Queues in strict FIFO order while healthy workers exist in `pool`, failing only when zero
    /// healthy workers remain continuously for `no_worker_timeout`.
    pub async fn acquire_worker_resources_queued(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        no_worker_timeout: Duration,
    ) -> Result<WorkerSlotLease, RunnerError> {
        self.acquire_worker_resources_queued_bounded(pool, repo_id, demand, no_worker_timeout, None)
            .await
    }

    /// Queues in strict FIFO order while healthy workers exist in `pool`, enforcing both a
    /// continuous zero-worker timeout (`no_worker_timeout`) and an optional overall busy-queue
    /// deadline (`max_queue_wait`).
    pub async fn acquire_worker_resources_queued_bounded(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        no_worker_timeout: Duration,
        max_queue_wait: Option<Duration>,
    ) -> Result<WorkerSlotLease, RunnerError> {
        let empty = HashSet::new();
        self.acquire_worker_resources_queued_bounded_excluding(
            pool,
            repo_id,
            demand,
            no_worker_timeout,
            max_queue_wait,
            &empty,
        )
        .await
    }

    pub(super) async fn acquire_worker_resources_queued_bounded_excluding(
        self: &Arc<Self>,
        pool: &str,
        repo_id: &str,
        demand: StepResourceDemand,
        no_worker_timeout: Duration,
        max_queue_wait: Option<Duration>,
        excluded_workers: &HashSet<String>,
    ) -> Result<WorkerSlotLease, RunnerError> {
        self.acquire_worker_resources_with_bounds(
            pool,
            repo_id,
            demand,
            AcquireWaitMode::Queued {
                no_worker_timeout,
                max_queue_wait,
            },
            excluded_workers,
        )
        .await
    }

    pub fn topology_version(&self) -> u64 {
        self.topology_version.load(Ordering::Acquire)
    }

    pub fn active_endpoints(&self) -> HashSet<String> {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.prune_expired(now, ttl) {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        state.workers.values().map(|w| w.endpoint.clone()).collect()
    }

    pub fn active_worker_count(&self, pool: &str) -> usize {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.prune_expired(now, ttl) {
            self.topology_version.fetch_add(1, Ordering::Release);
        }
        state
            .workers
            .values()
            .filter(|w| pool == "*" || w.pool == pool)
            .count()
    }

    pub fn snapshot(&self) -> ClusterStatusSnapshot {
        let now = unix_now_ms();
        let ttl = self.heartbeat_ttl_ms;
        let mut workers = Vec::new();
        let mut total_slots = 0u32;
        let mut effective_slots = 0u32;
        let mut in_flight_slots = 0u32;
        let mut total_vcpus = 0u32;
        let mut used_vcpus = 0u32;
        let mut total_memory_mb = 0u32;
        let mut used_memory_mb = 0u32;

        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.prune_expired(now, ttl) {
                self.topology_version.fetch_add(1, Ordering::Release);
            }
            for w in state.workers.values() {
                total_slots = total_slots.saturating_add(w.max_slots);
                effective_slots = effective_slots.saturating_add(w.effective_slots);
                in_flight_slots = in_flight_slots.saturating_add(w.in_flight);
                total_vcpus = total_vcpus.saturating_add(w.capacity_vcpus);
                used_vcpus = used_vcpus.saturating_add(w.used_vcpus);
                total_memory_mb = total_memory_mb.saturating_add(w.capacity_memory_mb);
                used_memory_mb = used_memory_mb.saturating_add(w.used_memory_mb);
                workers.push(WorkerStatusDto {
                    worker_id: w.worker_id.clone(),
                    endpoint: w.endpoint.clone(),
                    pool: w.pool.clone(),
                    backend: w.backend.clone(),
                    max_slots: w.max_slots,
                    effective_slots: w.effective_slots,
                    in_flight: w.in_flight,
                    capacity_vcpus: w.capacity_vcpus,
                    used_vcpus: w.used_vcpus,
                    capacity_memory_mb: w.capacity_memory_mb,
                    used_memory_mb: w.used_memory_mb,
                    l1_cached_blobs: w.l1_cached_blobs,
                    pressure: w.pressure.clone(),
                    age_ms: now.saturating_sub(w.last_seen_unix_ms),
                });
            }
        }
        workers.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));

        ClusterStatusSnapshot {
            queued_steps: self.queued_steps.load(Ordering::Acquire),
            total_workers: workers.len(),
            total_slots,
            effective_slots,
            in_flight_slots,
            total_vcpus,
            used_vcpus,
            total_memory_mb,
            used_memory_mb,
            workers,
        }
    }
}

pub struct WorkspaceGuard {
    pub(super) registry: Arc<WorkerRegistry>,
    pub(super) token: String,
}

impl Drop for WorkspaceGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.registry.active_workspaces.write() {
            guard.remove(&self.token);
        }
    }
}

pub struct WorkerSlotLease {
    pub(super) registry: Arc<WorkerRegistry>,
    pub(super) lease_id: u64,
    pub(super) generation: u64,
    pub worker_id: String,
    pub endpoint: String,
    pub reserved_vcpus: u32,
    pub reserved_memory_mb: u32,
}

impl Drop for WorkerSlotLease {
    fn drop(&mut self) {
        {
            let mut state = self
                .registry
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(removed) = state.active_leases.remove(&self.lease_id) {
                let current_gen = state
                    .worker_generations
                    .get(&removed.worker_id)
                    .map(|g| g.generation);
                if current_gen == Some(self.generation)
                    && let Some(w) = state.workers.get_mut(&removed.worker_id)
                {
                    w.in_flight = w.in_flight.saturating_sub(1);
                    w.used_vcpus = w.used_vcpus.saturating_sub(removed.vcpus);
                    w.used_memory_mb = w.used_memory_mb.saturating_sub(removed.memory_mb);
                }
                state.prune_idle_generations();
            }
        }
        self.registry.slot_notify.notify_waiters();
    }
}

/// RAII guard that enqueues a FIFO waiter ticket on entry and removes it + notifies
/// remaining waiters on drop so cancelled or satisfied heads immediately promote the next waiter.
pub(super) struct QueueWaiterGuard<'a> {
    pub(super) registry: &'a WorkerRegistry,
    pub(super) ticket_id: u64,
}

impl<'a> QueueWaiterGuard<'a> {
    pub(super) fn enter(
        registry: &'a WorkerRegistry,
        pool: &str,
        demand: StepResourceDemand,
        excluded_workers: &HashSet<String>,
    ) -> Self {
        let mut q = registry
            .wait_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let ticket_id = registry.next_waiter_id.fetch_add(1, Ordering::Relaxed);
        q.push_back(QueuedWaiter {
            ticket_id,
            pool: pool.to_string(),
            demand,
            bypass_count: 0,
            excluded_workers: excluded_workers.clone(),
        });
        registry.queued_steps.fetch_add(1, Ordering::AcqRel);
        Self {
            registry,
            ticket_id,
        }
    }
}

impl Drop for QueueWaiterGuard<'_> {
    fn drop(&mut self) {
        {
            let mut q = self
                .registry
                .wait_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(pos) = q.iter().position(|w| w.ticket_id == self.ticket_id) {
                q.remove(pos);
            }
            self.registry.queued_steps.fetch_sub(1, Ordering::AcqRel);
        }
        self.registry.slot_notify.notify_waiters();
    }
}
fn ip_in_cidr(ip: std::net::IpAddr, cidr: &str) -> bool {
    let Some((addr_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(net_ip), Ok(prefix)) = (
        addr_str.parse::<std::net::IpAddr>(),
        prefix_str.parse::<u32>(),
    ) else {
        return false;
    };
    match (ip, net_ip) {
        (std::net::IpAddr::V4(v4), std::net::IpAddr::V4(net)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(v4) & mask) == (u32::from(net) & mask)
        }
        (std::net::IpAddr::V6(v6), std::net::IpAddr::V6(net)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(v6) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

/// Returns `true` for cloud metadata endpoints and link-local addresses that worker
/// registration must never accept by default.
pub(crate) fn is_metadata_or_link_local_host(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        normalized.as_str(),
        "metadata.google.internal" | "metadata.goog"
    ) {
        return true;
    }
    match normalized.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_link_local(),
        Ok(std::net::IpAddr::V6(v6)) => {
            if v6
                .to_ipv4_mapped()
                .is_some_and(|mapped| mapped.is_link_local())
            {
                return true;
            }
            let first = v6.segments()[0];
            (first & 0xffc0) == 0xfe80
                || v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
        Err(_) => false,
    }
}

/// Checks whether a worker gRPC endpoint host matches an optional host/suffix/CIDR allowlist.
#[cfg(test)]
pub(crate) fn worker_endpoint_host_allowed(endpoint: &str, allowed_hosts: &[String]) -> bool {
    worker_endpoint_host_allowed_with_policy(endpoint, allowed_hosts, false)
}

/// Checks whether a worker gRPC endpoint host is allowed under the active allowlist and TLS policy.
/// When `allowed_hosts` is empty, metadata/link-local targets are always rejected and TLS mode
/// fails closed (requiring `--allowed-worker-hosts`).
pub(crate) fn worker_endpoint_host_allowed_with_policy(
    endpoint: &str,
    allowed_hosts: &[String],
    require_tls: bool,
) -> bool {
    let Ok(parsed) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    let Some(raw_host) = parsed.host_str() else {
        return false;
    };
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host)
        .to_ascii_lowercase();
    if allowed_hosts.is_empty() {
        if require_tls || is_metadata_or_link_local_host(&host) {
            return false;
        }
        return true;
    }
    let parsed_ip = host.parse::<std::net::IpAddr>().ok();
    for entry in allowed_hosts {
        let pat = entry.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat.contains('/') {
            if parsed_ip.is_some_and(|ip| ip_in_cidr(ip, &pat)) {
                return true;
            }
            continue;
        }
        let norm_pat = pat
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&pat);
        if norm_pat.starts_with('.') {
            if host.ends_with(norm_pat) && host.len() > norm_pat.len() {
                return true;
            }
        } else if host == norm_pat {
            return true;
        }
    }
    false
}

/// gRPC service exposed by `sumex-server` for worker registration, heartbeats, and CAS blob sync.
pub struct WorkerRegistryGrpcService {
    pub(super) registry: Arc<WorkerRegistry>,
    pub(super) auth_token: Option<String>,
    pub(super) fetch_only_auth_token: Option<String>,
    pub(super) require_tls: bool,
    pub(super) allowed_worker_hosts: Vec<String>,
}

impl WorkerRegistryGrpcService {
    pub fn new(registry: Arc<WorkerRegistry>) -> Self {
        Self {
            registry,
            auth_token: None,
            fetch_only_auth_token: None,
            require_tls: false,
            allowed_worker_hosts: Vec::new(),
        }
    }

    pub fn with_auth_token(mut self, token: Option<String>) -> Self {
        self.auth_token = token;
        self
    }

    /// Configures a dedicated fetch-only Bearer token (used by passive Pool B sandboxes)
    /// that authorizes `FetchBlobs` only and is rejected by `RegisterWorker`, `Heartbeat`,
    /// and `DeregisterWorker`.
    pub fn with_fetch_only_auth_token(mut self, token: Option<String>) -> Self {
        self.fetch_only_auth_token = token;
        self
    }

    pub fn with_require_tls(mut self, require_tls: bool) -> Self {
        self.require_tls = require_tls;
        self
    }

    pub fn with_allowed_worker_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_worker_hosts = hosts;
        self
    }

    pub(super) fn check_auth<T>(&self, req: &Request<T>) -> Result<(), Status> {
        check_grpc_bearer_auth(self.auth_token.as_deref(), req)
    }

    pub(super) fn check_fetch_auth<T>(&self, req: &Request<T>) -> Result<(), Status> {
        if self.auth_token.is_none() && self.fetch_only_auth_token.is_none() {
            return Ok(());
        }
        if self.auth_token.is_some()
            && check_grpc_bearer_auth(self.auth_token.as_deref(), req).is_ok()
        {
            return Ok(());
        }
        if self.fetch_only_auth_token.is_some()
            && check_grpc_bearer_auth(self.fetch_only_auth_token.as_deref(), req).is_ok()
        {
            return Ok(());
        }
        Err(Status::unauthenticated(
            "missing or invalid worker bearer token",
        ))
    }
}

#[tonic::async_trait]
impl pb::worker_registry_service_server::WorkerRegistryService for WorkerRegistryGrpcService {
    async fn register_worker(
        &self,
        request: Request<pb::RegisterWorkerRequest>,
    ) -> Result<Response<pb::RegisterWorkerResponse>, Status> {
        self.check_auth(&request)?;
        let peer = WorkerPeerIdentity::from_request(&request);
        let req = request.into_inner();
        if req.worker_id.trim().is_empty() || req.endpoint.trim().is_empty() {
            return Err(Status::invalid_argument(
                "worker_id and endpoint are required",
            ));
        }
        validate_grpc_endpoint_url(&req.endpoint, self.require_tls)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        if !worker_endpoint_host_allowed_with_policy(
            &req.endpoint,
            &self.allowed_worker_hosts,
            self.require_tls,
        ) {
            return Err(Status::permission_denied(
                "worker endpoint host is not allowed (configure --allowed-worker-hosts for TLS deployments and avoid metadata/link-local targets)",
            ));
        }
        self.registry.register_worker_with_peer(&req, peer)?;
        info!(
            worker_id = %req.worker_id,
            endpoint = %req.endpoint,
            pool = %req.pool,
            backend = %req.backend,
            max_slots = req.max_slots,
            "registered remote worker"
        );
        Ok(Response::new(pb::RegisterWorkerResponse {
            accepted: true,
            heartbeat_ttl_ms: self.registry.heartbeat_ttl_ms,
        }))
    }

    async fn heartbeat(
        &self,
        request: Request<pb::HeartbeatRequest>,
    ) -> Result<Response<pb::HeartbeatResponse>, Status> {
        self.check_auth(&request)?;
        let peer = WorkerPeerIdentity::from_request(&request);
        let req = request.into_inner();
        let ok = self.registry.heartbeat_with_peer(&req, peer)?;
        Ok(Response::new(pb::HeartbeatResponse { ok }))
    }

    async fn deregister_worker(
        &self,
        request: Request<pb::DeregisterWorkerRequest>,
    ) -> Result<Response<pb::DeregisterWorkerResponse>, Status> {
        self.check_auth(&request)?;
        let peer = WorkerPeerIdentity::from_request(&request);
        let req = request.into_inner();
        let ok = self
            .registry
            .deregister_worker_with_peer(&req.worker_id, peer)?;
        info!(worker_id = %req.worker_id, existed = ok, "deregistered remote worker");
        Ok(Response::new(pb::DeregisterWorkerResponse { ok }))
    }

    async fn fetch_blobs(
        &self,
        request: Request<pb::FetchBlobsRequest>,
    ) -> Result<Response<pb::FetchBlobsResponse>, Status> {
        self.check_fetch_auth(&request)?;
        let req = request.into_inner();
        let blobs = self
            .registry
            .fetch_blobs(&req.workspace_token, &req.sha256_digests)
            .await?;
        Ok(Response::new(pb::FetchBlobsResponse { blobs }))
    }
}
