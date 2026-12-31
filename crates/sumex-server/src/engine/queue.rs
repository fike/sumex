// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sumex_core::cas::unix_now_ms;
use sumex_core::{
    CasStore, MAX_CONCURRENCY_LIMIT, MIN_CONCURRENCY_LIMIT, StoredStepQueueEntry,
    validate_concurrency_group_name,
};
use tokio::sync::{Notify, watch};
use tracing::warn;
use ulid::Ulid;

pub const DEFAULT_CONCURRENCY_GROUP_LIMIT: u32 = 2;
pub const DEFAULT_MAX_QUEUED_STEPS: usize = 256;
pub const DEFAULT_STEP_QUEUE_WAIT_TIMEOUT_SECS: u64 = 1800;
pub const DEFAULT_DRR_QUANTUM: u32 = 2;

/// Returned when `StepConcurrencyQueue` reaches `max_queue_depth`.
#[derive(Debug, Clone)]
pub struct QueueFullError {
    pub group: String,
    pub max_depth: usize,
}

impl std::fmt::Display for QueueFullError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "step queue full for concurrency group '{}' (max depth {})",
            self.group, self.max_depth
        )
    }
}

impl std::error::Error for QueueFullError {}

/// Returned when a step exceeds its queue-wait timeout before acquiring a concurrency permit.
#[derive(Debug, Clone)]
pub struct QueueWaitTimeoutError {
    pub group: String,
    pub timeout_ms: u64,
    pub active: u32,
    pub queued: usize,
}

impl std::fmt::Display for QueueWaitTimeoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "step queued in concurrency group '{}' timed out after {}ms ({} active, {} queued)",
            self.group, self.timeout_ms, self.active, self.queued
        )
    }
}

impl std::error::Error for QueueWaitTimeoutError {}

/// Returned when an in-flight or queued run is cancelled (for example, superseded by a newer PR SHA).
#[derive(Debug, Clone)]
pub struct RunCancelledError {
    pub reason: String,
}

impl std::fmt::Display for RunCancelledError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "run cancelled: {}", self.reason)
    }
}

impl std::error::Error for RunCancelledError {}

/// Returns `true` if `err` represents a concurrency-queue saturation or wait-timeout error.
pub fn is_queue_error(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|c| c.is::<QueueFullError>() || c.is::<QueueWaitTimeoutError>())
}

/// Returns `true` if `err` represents an explicit run cancellation (`RunCancelledError`).
pub fn is_run_cancelled_error(err: &anyhow::Error) -> bool {
    err.chain().any(|c| c.is::<RunCancelledError>())
}

/// Parses `--concurrency-group-limit GROUP=LIMIT` entries into a validated map.
pub fn parse_concurrency_group_limits(entries: &[String]) -> Result<BTreeMap<String, u32>> {
    let mut map = BTreeMap::new();
    for raw in entries {
        let trimmed = raw.trim();
        let Some((group_raw, limit_raw)) = trimmed.split_once('=') else {
            anyhow::bail!("invalid concurrency group limit '{raw}': expected GROUP=LIMIT");
        };
        let group = group_raw.trim();
        if let Err(reason) = validate_concurrency_group_name(group) {
            anyhow::bail!("invalid concurrency group '{group}': {reason}");
        }
        let limit: u32 = limit_raw
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid concurrency limit for '{group}': {limit_raw}"))?;
        if !(MIN_CONCURRENCY_LIMIT..=MAX_CONCURRENCY_LIMIT).contains(&limit) {
            anyhow::bail!(
                "concurrency limit for '{group}' ({limit}) must be within {MIN_CONCURRENCY_LIMIT}..={MAX_CONCURRENCY_LIMIT}"
            );
        }
        map.insert(group.to_string(), limit);
    }
    Ok(map)
}

/// Configuration for `StepConcurrencyQueue`.
#[derive(Debug, Clone)]
pub struct StepQueueConfig {
    pub group_limits: BTreeMap<String, u32>,
    pub default_group_limit: u32,
    pub max_queue_depth: usize,
    pub queue_wait_timeout: Duration,
    pub drr_quantum: u32,
}

impl Default for StepQueueConfig {
    fn default() -> Self {
        Self {
            group_limits: BTreeMap::new(),
            default_group_limit: DEFAULT_CONCURRENCY_GROUP_LIMIT,
            max_queue_depth: DEFAULT_MAX_QUEUED_STEPS,
            queue_wait_timeout: Duration::from_secs(DEFAULT_STEP_QUEUE_WAIT_TIMEOUT_SECS),
            drr_quantum: DEFAULT_DRR_QUANTUM,
        }
    }
}

/// Metadata reported when a step enters the contended wait queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepQueuedInfo {
    pub step_id: String,
    pub group: String,
    pub queue_position: u64,
    pub reason: String,
}

/// Parameters describing one concurrency-group admission request.
#[derive(Debug, Clone)]
pub struct StepQueueRequest {
    pub run_id: String,
    pub repo_id: String,
    pub pr_key: String,
    pub step_id: String,
    pub group: String,
    pub pipeline_limit: Option<u32>,
    pub queue_timeout: Option<Duration>,
}

/// Point-in-time queue snapshot for one concurrency group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupQueueSnapshot {
    pub in_flight: u32,
    pub queued: usize,
    pub effective_limit: u32,
}

/// Point-in-time queue snapshot across all concurrency groups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepQueueSnapshot {
    pub total_queued: usize,
    pub total_in_flight: u32,
    pub groups: BTreeMap<String, GroupQueueSnapshot>,
}

/// Pluggable durable backing store for queued/active step admission tickets.
#[async_trait]
pub trait StepQueueStore: Send + Sync {
    async fn persist_enqueued(&self, entry: &StoredStepQueueEntry) -> Result<()>;
    async fn mark_running(&self, ticket_id: &str, started_at_unix_ms: u64) -> Result<()>;
    async fn remove(&self, ticket_id: &str) -> Result<()>;
    async fn recover_stale(&self) -> Result<u64>;
}

/// Default SQLite WAL-backed `StepQueueStore` reusing `CasStore`.
pub struct SqliteStepQueueStore(pub CasStore);

#[async_trait]
impl StepQueueStore for SqliteStepQueueStore {
    async fn persist_enqueued(&self, entry: &StoredStepQueueEntry) -> Result<()> {
        self.0.enqueue_step_queue_entry(entry).await
    }

    async fn mark_running(&self, ticket_id: &str, started_at_unix_ms: u64) -> Result<()> {
        let _ = self
            .0
            .mark_step_queue_entry_running(ticket_id, started_at_unix_ms)
            .await?;
        Ok(())
    }

    async fn remove(&self, ticket_id: &str) -> Result<()> {
        let _ = self.0.delete_step_queue_entry(ticket_id).await?;
        Ok(())
    }

    async fn recover_stale(&self) -> Result<u64> {
        self.0.recover_stale_step_queue_entries().await
    }
}

/// Lightweight in-memory `StepQueueStore` for tests or ephemeral configurations.
#[derive(Default)]
pub struct InMemoryStepQueueStore {
    entries: Mutex<BTreeMap<String, StoredStepQueueEntry>>,
}

#[async_trait]
impl StepQueueStore for InMemoryStepQueueStore {
    async fn persist_enqueued(&self, entry: &StoredStepQueueEntry) -> Result<()> {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(entry.ticket_id.clone(), entry.clone());
        Ok(())
    }

    async fn mark_running(&self, ticket_id: &str, started_at_unix_ms: u64) -> Result<()> {
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(ticket_id)
        {
            entry.state = "RUNNING".to_string();
            entry.started_at_unix_ms = Some(started_at_unix_ms);
        }
        Ok(())
    }

    async fn remove(&self, ticket_id: &str) -> Result<()> {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(ticket_id);
        Ok(())
    }

    async fn recover_stale(&self) -> Result<u64> {
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let count = guard.len() as u64;
        guard.clear();
        Ok(count)
    }
}

/// Pluggable scheduler interface for step concurrency admission.
#[async_trait]
pub trait ConcurrencyScheduler: Send + Sync {
    fn try_acquire(
        self: &Arc<Self>,
        _group: &str,
        _pipeline_limit: Option<u32>,
    ) -> Option<StepConcurrencyPermit> {
        None
    }

    async fn acquire(
        self: &Arc<Self>,
        req: StepQueueRequest,
        cancel_rx: Option<watch::Receiver<bool>>,
        on_queued: &(dyn Fn(StepQueuedInfo) + Send + Sync),
    ) -> Result<StepConcurrencyPermit>;

    fn snapshot(&self) -> StepQueueSnapshot;
}

struct QueuedTicket {
    ticket_id: String,
    effective_limit: u32,
    notify: Arc<Notify>,
}

struct GroupState {
    in_flight: u32,
    configured_limit: u32,
    queues: HashMap<String, VecDeque<QueuedTicket>>,
    deficits: HashMap<String, u32>,
    active_order: VecDeque<String>,
    granted_tickets: HashSet<String>,
}

impl GroupState {
    fn new(configured_limit: u32) -> Self {
        Self {
            in_flight: 0,
            configured_limit,
            queues: HashMap::new(),
            deficits: HashMap::new(),
            active_order: VecDeque::new(),
            granted_tickets: HashSet::new(),
        }
    }

    fn queued_count(&self) -> usize {
        self.queues.values().map(VecDeque::len).sum()
    }
}

struct QueueState {
    total_queued: usize,
    total_in_flight: u32,
    groups: BTreeMap<String, GroupState>,
}

/// Bounded, DRR-fair step concurrency queue with SQLite WAL persistence.
pub struct StepConcurrencyQueue {
    config: StepQueueConfig,
    store: Arc<dyn StepQueueStore>,
    state: Mutex<QueueState>,
}

impl StepConcurrencyQueue {
    pub fn new(config: StepQueueConfig, store: Arc<dyn StepQueueStore>) -> Self {
        Self {
            config,
            store,
            state: Mutex::new(QueueState {
                total_queued: 0,
                total_in_flight: 0,
                groups: BTreeMap::new(),
            }),
        }
    }

    pub fn config(&self) -> &StepQueueConfig {
        &self.config
    }

    pub async fn recover_stale(&self) -> Result<u64> {
        self.store.recover_stale().await
    }

    pub fn resolve_effective_limit(&self, group: &str, pipeline_limit: Option<u32>) -> u32 {
        let server_opt = self
            .config
            .group_limits
            .get(group)
            .copied()
            .map(|l| l.clamp(MIN_CONCURRENCY_LIMIT, MAX_CONCURRENCY_LIMIT));
        let pipe_opt =
            pipeline_limit.map(|l| l.clamp(MIN_CONCURRENCY_LIMIT, MAX_CONCURRENCY_LIMIT));
        match (server_opt, pipe_opt) {
            (Some(srv), Some(pipe)) => srv.min(pipe),
            (Some(srv), None) => srv,
            (None, Some(pipe)) => pipe,
            (None, None) => self
                .config
                .default_group_limit
                .clamp(MIN_CONCURRENCY_LIMIT, MAX_CONCURRENCY_LIMIT),
        }
    }

    fn dispatch_group(&self, state: &mut QueueState, group: &str) {
        let quantum = self.config.drr_quantum.max(1);
        let Some(g) = state.groups.get_mut(group) else {
            return;
        };
        let mut skipped_rounds = 0usize;
        while !g.active_order.is_empty() {
            let max_skips = g.active_order.len();
            if skipped_rounds >= max_skips {
                break;
            }
            let Some(fair_key) = g.active_order.pop_front() else {
                break;
            };
            let Some(queue) = g.queues.get_mut(&fair_key) else {
                g.deficits.remove(&fair_key);
                continue;
            };
            if queue.is_empty() {
                g.queues.remove(&fair_key);
                g.deficits.remove(&fair_key);
                continue;
            }
            skipped_rounds = skipped_rounds.saturating_add(1);
            let Some(front_limit) = queue.front().map(|t| t.effective_limit) else {
                continue;
            };
            if g.in_flight >= front_limit {
                g.active_order.push_back(fair_key);
                continue;
            }

            let mut deficit = g.deficits.remove(&fair_key).unwrap_or(0);
            if deficit == 0 {
                deficit = quantum;
            }
            while deficit > 0 {
                let Some(next_limit) = queue.front().map(|t| t.effective_limit) else {
                    break;
                };
                if g.in_flight >= next_limit {
                    break;
                }
                let Some(ticket) = queue.pop_front() else {
                    break;
                };
                skipped_rounds = 0;
                deficit = deficit.saturating_sub(1);
                g.in_flight = g.in_flight.saturating_add(1);
                state.total_in_flight = state.total_in_flight.saturating_add(1);
                state.total_queued = state.total_queued.saturating_sub(1);
                g.granted_tickets.insert(ticket.ticket_id);
                ticket.notify.notify_one();
            }
            if queue.is_empty() {
                g.queues.remove(&fair_key);
                g.deficits.remove(&fair_key);
            } else {
                g.deficits.insert(fair_key.clone(), deficit);
                g.active_order.push_back(fair_key);
            }
        }
    }

    fn try_claim_granted(&self, group: &str, ticket_id: &str) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state
            .groups
            .get_mut(group)
            .is_some_and(|g| g.granted_tickets.remove(ticket_id))
    }

    fn release_active(&self, group: &str, ticket_id: &str, persisted: bool) {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(g) = state.groups.get_mut(group) {
                g.in_flight = g.in_flight.saturating_sub(1);
                state.total_in_flight = state.total_in_flight.saturating_sub(1);
            }
            self.dispatch_group(&mut state, group);
            if state.groups.get(group).is_some_and(|g| {
                g.in_flight == 0 && g.queues.is_empty() && g.granted_tickets.is_empty()
            }) {
                state.groups.remove(group);
            }
        }
        if persisted {
            self.spawn_store_remove(ticket_id);
        }
    }

    fn cancel_ticket(&self, group: &str, fair_key: &str, ticket_id: &str, persisted: bool) {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(g) = state.groups.get_mut(group) {
                if g.granted_tickets.remove(ticket_id) {
                    g.in_flight = g.in_flight.saturating_sub(1);
                    state.total_in_flight = state.total_in_flight.saturating_sub(1);
                    self.dispatch_group(&mut state, group);
                } else {
                    let mut removed = false;
                    let mut now_empty = false;
                    if let Some(q) = g.queues.get_mut(fair_key) {
                        if let Some(pos) = q.iter().position(|t| t.ticket_id == ticket_id) {
                            q.remove(pos);
                            removed = true;
                        }
                        now_empty = q.is_empty();
                    }
                    if now_empty {
                        g.queues.remove(fair_key);
                        g.deficits.remove(fair_key);
                        g.active_order.retain(|k| k != fair_key);
                    }
                    if removed {
                        state.total_queued = state.total_queued.saturating_sub(1);
                    }
                }
            }
            if state.groups.get(group).is_some_and(|g| {
                g.in_flight == 0 && g.queues.is_empty() && g.granted_tickets.is_empty()
            }) {
                state.groups.remove(group);
            }
        }
        if persisted {
            self.spawn_store_remove(ticket_id);
        }
    }

    fn spawn_store_remove(&self, ticket_id: &str) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let store = Arc::clone(&self.store);
            let tid = ticket_id.to_string();
            handle.spawn(async move {
                if let Err(err) = store.remove(&tid).await {
                    warn!(ticket_id = %tid, error = %err, "failed removing step queue ticket");
                }
            });
        }
    }

    fn group_counts(&self, group: &str) -> (u32, usize) {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state
            .groups
            .get(group)
            .map(|g| (g.in_flight, g.queued_count()))
            .unwrap_or((0, 0))
    }
}

/// RAII concurrency permit; dropping it releases the slot and dispatches the next fair waiter.
pub struct StepConcurrencyPermit {
    queue: Arc<StepConcurrencyQueue>,
    ticket_id: String,
    group: String,
    waited_ms: u64,
    persisted: bool,
    released: bool,
}

impl StepConcurrencyPermit {
    fn new(
        queue: Arc<StepConcurrencyQueue>,
        ticket_id: String,
        group: String,
        waited_ms: u64,
        persisted: bool,
    ) -> Self {
        Self {
            queue,
            ticket_id,
            group,
            waited_ms,
            persisted,
            released: false,
        }
    }

    /// Milliseconds spent waiting in the concurrency queue before acquiring this permit.
    pub fn waited_ms(&self) -> u64 {
        self.waited_ms
    }

    pub fn group(&self) -> &str {
        &self.group
    }

    /// Releases the permit and awaits removal of its persisted backing row (when any).
    pub async fn release_async(mut self) {
        if self.released {
            return;
        }
        self.released = true;
        self.queue
            .release_active(&self.group, &self.ticket_id, false);
        if self.persisted {
            let _ = self.queue.store.remove(&self.ticket_id).await;
        }
    }
}

impl Drop for StepConcurrencyPermit {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.queue
                .release_active(&self.group, &self.ticket_id, self.persisted);
        }
    }
}

struct WaiterDropGuard {
    queue: Arc<StepConcurrencyQueue>,
    ticket_id: String,
    group: String,
    fair_key: String,
    persisted: bool,
    armed: bool,
}

impl Drop for WaiterDropGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            self.queue
                .cancel_ticket(&self.group, &self.fair_key, &self.ticket_id, self.persisted);
        }
    }
}

async fn wait_for_cancel(cancel_rx: &mut Option<watch::Receiver<bool>>) {
    crate::engine::wait_for_shutdown(cancel_rx).await;
}

#[async_trait]
impl ConcurrencyScheduler for StepConcurrencyQueue {
    fn try_acquire(
        self: &Arc<Self>,
        group: &str,
        pipeline_limit: Option<u32>,
    ) -> Option<StepConcurrencyPermit> {
        let effective_limit = self.resolve_effective_limit(group, pipeline_limit);
        let default_limit = self.resolve_effective_limit(group, None);
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let g = state
            .groups
            .entry(group.to_string())
            .or_insert_with(|| GroupState::new(default_limit));
        g.configured_limit = default_limit;
        if g.in_flight < effective_limit && g.queued_count() == 0 {
            g.in_flight = g.in_flight.saturating_add(1);
            state.total_in_flight = state.total_in_flight.saturating_add(1);
            let ticket_id = format!("sq_{}", Ulid::generate());
            return Some(StepConcurrencyPermit::new(
                Arc::clone(self),
                ticket_id,
                group.to_string(),
                0,
                false,
            ));
        }
        None
    }

    async fn acquire(
        self: &Arc<Self>,
        req: StepQueueRequest,
        mut cancel_rx: Option<watch::Receiver<bool>>,
        on_queued: &(dyn Fn(StepQueuedInfo) + Send + Sync),
    ) -> Result<StepConcurrencyPermit> {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(anyhow::Error::new(RunCancelledError {
                reason: format!(
                    "run cancelled before acquiring concurrency group '{}'",
                    req.group
                ),
            }));
        }

        let effective_limit = self.resolve_effective_limit(&req.group, req.pipeline_limit);
        let fair_key = format!("{}::{}", req.repo_id, req.pr_key);
        let ticket_id = format!("sq_{}", Ulid::generate());
        let notify = Arc::new(Notify::new());
        let timeout = req.queue_timeout.unwrap_or(self.config.queue_wait_timeout);

        let queued_info = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let default_limit = self.resolve_effective_limit(&req.group, None);
            let total_queued = state.total_queued;
            let g = state
                .groups
                .entry(req.group.clone())
                .or_insert_with(|| GroupState::new(default_limit));
            g.configured_limit = default_limit;

            if g.in_flight < effective_limit && g.queued_count() == 0 {
                g.in_flight = g.in_flight.saturating_add(1);
                state.total_in_flight = state.total_in_flight.saturating_add(1);
                return Ok(StepConcurrencyPermit::new(
                    Arc::clone(self),
                    ticket_id,
                    req.group,
                    0,
                    false,
                ));
            }

            if total_queued >= self.config.max_queue_depth {
                return Err(anyhow::Error::new(QueueFullError {
                    group: req.group,
                    max_depth: self.config.max_queue_depth,
                }));
            }

            let entry = g.queues.entry(fair_key.clone()).or_default();
            if !g.active_order.iter().any(|k| k == &fair_key) {
                g.active_order.push_back(fair_key.clone());
            }
            entry.push_back(QueuedTicket {
                ticket_id: ticket_id.clone(),
                effective_limit,
                notify: Arc::clone(&notify),
            });
            let queue_position = g.queued_count() as u64;
            let reason = format!(
                "waiting for concurrency group '{}' ({}/{} active)",
                req.group, g.in_flight, effective_limit
            );
            state.total_queued = state.total_queued.saturating_add(1);
            StepQueuedInfo {
                step_id: req.step_id.clone(),
                group: req.group.clone(),
                queue_position,
                reason,
            }
        };

        let mut wait_guard = WaiterDropGuard {
            queue: Arc::clone(self),
            ticket_id: ticket_id.clone(),
            group: req.group.clone(),
            fair_key,
            persisted: false,
            armed: true,
        };

        on_queued(queued_info);

        let stored = StoredStepQueueEntry {
            ticket_id: ticket_id.clone(),
            run_id: req.run_id,
            repo_id: req.repo_id,
            pr_key: req.pr_key,
            step_id: req.step_id,
            concurrency_group: req.group.clone(),
            weight: 1,
            state: "QUEUED".to_string(),
            enqueued_at_unix_ms: unix_now_ms(),
            started_at_unix_ms: None,
        };
        if let Err(err) = self.store.persist_enqueued(&stored).await {
            warn!(ticket_id = %ticket_id, error = %err, "failed persisting queued step ticket");
        } else {
            wait_guard.persisted = true;
        }

        let q_start = Instant::now();
        let queue_deadline = tokio::time::Instant::from_std(q_start + timeout);

        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.try_claim_granted(&req.group, &ticket_id) {
                let persisted = wait_guard.persisted;
                wait_guard.armed = false;
                let permit = StepConcurrencyPermit::new(
                    Arc::clone(self),
                    ticket_id.clone(),
                    req.group,
                    q_start.elapsed().as_millis() as u64,
                    persisted,
                );
                if persisted
                    && let Err(err) = self.store.mark_running(&ticket_id, unix_now_ms()).await
                {
                    warn!(ticket_id = %ticket_id, error = %err, "failed marking step queue ticket RUNNING");
                }
                return Ok(permit);
            }

            tokio::select! {
                biased;
                () = wait_for_cancel(&mut cancel_rx) => {
                    return Err(anyhow::Error::new(RunCancelledError {
                        reason: format!(
                            "run cancelled while queued for concurrency group '{}'",
                            req.group
                        ),
                    }));
                }
                () = tokio::time::sleep_until(queue_deadline) => {
                    let (active, queued) = self.group_counts(&req.group);
                    return Err(anyhow::Error::new(QueueWaitTimeoutError {
                        group: req.group,
                        timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                        active,
                        queued,
                    }));
                }
                () = &mut notified => {}
            }
        }
    }

    fn snapshot(&self) -> StepQueueSnapshot {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let groups = state
            .groups
            .iter()
            .map(|(name, g)| {
                (
                    name.clone(),
                    GroupQueueSnapshot {
                        in_flight: g.in_flight,
                        queued: g.queued_count(),
                        effective_limit: g.configured_limit,
                    },
                )
            })
            .collect();
        StepQueueSnapshot {
            total_queued: state.total_queued,
            total_in_flight: state.total_in_flight,
            groups,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn mk_req(repo: &str, pr: &str, step: &str, group: &str) -> StepQueueRequest {
        StepQueueRequest {
            run_id: format!("run-{repo}-{pr}-{step}"),
            repo_id: repo.into(),
            pr_key: pr.into(),
            step_id: step.into(),
            group: group.into(),
            pipeline_limit: None,
            queue_timeout: None,
        }
    }

    #[test]
    fn parses_and_validates_concurrency_group_limits() {
        let parsed =
            parse_concurrency_group_limits(&["mutation=2".into(), "fuzz = 1".into()]).unwrap();
        assert_eq!(parsed.get("mutation"), Some(&2));
        assert_eq!(parsed.get("fuzz"), Some(&1));

        for bad in [
            "missing_eq",
            "=2",
            "../x=2",
            "mutation=0",
            "mutation=65",
            "mutation=abc",
        ] {
            assert!(
                parse_concurrency_group_limits(&[bad.into()]).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn effective_limit_caps_pipeline_with_server_policy() {
        let mut limits = BTreeMap::new();
        limits.insert("mutation".into(), 2);
        let q = StepConcurrencyQueue::new(
            StepQueueConfig {
                group_limits: limits,
                default_group_limit: 3,
                ..StepQueueConfig::default()
            },
            Arc::new(InMemoryStepQueueStore::default()),
        );
        assert_eq!(q.resolve_effective_limit("mutation", Some(1)), 1);
        assert_eq!(q.resolve_effective_limit("mutation", Some(4)), 2);
        assert_eq!(q.resolve_effective_limit("mutation", None), 2);
        assert_eq!(q.resolve_effective_limit("other", Some(5)), 5);
        assert_eq!(q.resolve_effective_limit("other", None), 3);
    }

    #[tokio::test]
    async fn enforces_cap_emits_queued_only_on_contention_and_handles_drr_fairness() {
        let store = Arc::new(InMemoryStepQueueStore::default());
        let q = Arc::new(StepConcurrencyQueue::new(
            StepQueueConfig {
                group_limits: BTreeMap::from([("mutation".into(), 1)]),
                drr_quantum: 1,
                queue_wait_timeout: Duration::from_secs(1),
                ..StepQueueConfig::default()
            },
            store.clone(),
        ));

        let fast_queued = Arc::new(AtomicBool::new(false));
        let fast_flag = fast_queued.clone();
        let p0 = q
            .acquire(mk_req("repo-a", "pr#1", "s0", "mutation"), None, &|_| {
                fast_flag.store(true, Ordering::SeqCst);
            })
            .await
            .unwrap();
        assert!(!fast_queued.load(Ordering::SeqCst));
        assert_eq!(p0.waited_ms(), 0);
        assert_eq!(p0.group(), "mutation");

        let order = Arc::new(Mutex::new(Vec::<String>::new()));
        let queued_events = Arc::new(Mutex::new(Vec::<(String, u64)>::new()));
        let mut handles = Vec::new();
        for (repo, step) in [
            ("repo-a", "a1"),
            ("repo-a", "a2"),
            ("repo-a", "a3"),
            ("repo-b", "b1"),
        ] {
            let q_c = q.clone();
            let order_c = order.clone();
            let qe_c = queued_events.clone();
            handles.push(tokio::spawn(async move {
                let permit = q_c
                    .acquire(mk_req(repo, "pr#1", step, "mutation"), None, &|info| {
                        qe_c.lock()
                            .unwrap()
                            .push((info.step_id, info.queue_position));
                    })
                    .await
                    .unwrap();
                order_c.lock().unwrap().push(step.to_string());
                tokio::time::sleep(Duration::from_millis(5)).await;
                permit.release_async().await;
            }));
            // Wait briefly so enqueue order is deterministic: a1, a2, a3, b1.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let snap = q.snapshot();
        assert_eq!(snap.total_in_flight, 1);
        assert_eq!(snap.total_queued, 4);
        assert_eq!(snap.groups["mutation"].queued, 4);
        assert_eq!(queued_events.lock().unwrap().len(), 4);

        p0.release_async().await;
        for h in handles {
            h.await.unwrap();
        }
        let got = order.lock().unwrap().clone();
        // With DRR quantum=1, repo-b ("b1") must NOT wait behind all three repo-a items.
        assert_eq!(got, vec!["a1", "b1", "a2", "a3"]);
        let snap_after = q.snapshot();
        assert_eq!(snap_after.total_in_flight, 0);
        assert_eq!(snap_after.total_queued, 0);
        assert!(store.entries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn enforces_max_depth_wait_timeout_cancel_and_zero_permit_leaks() {
        let q = Arc::new(StepConcurrencyQueue::new(
            StepQueueConfig {
                group_limits: BTreeMap::from([("mutation".into(), 1)]),
                max_queue_depth: 1,
                queue_wait_timeout: Duration::from_millis(40),
                ..StepQueueConfig::default()
            },
            Arc::new(InMemoryStepQueueStore::default()),
        ));

        let p0 = q
            .acquire(mk_req("r", "pr#1", "hold", "mutation"), None, &|_| {})
            .await
            .unwrap();

        let q_wait = q.clone();
        let wait_task = tokio::spawn(async move {
            q_wait
                .acquire(mk_req("r", "pr#1", "waiter", "mutation"), None, &|_| {})
                .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;

        let full_err = match q
            .acquire(mk_req("r", "pr#1", "overflow", "mutation"), None, &|_| {})
            .await
        {
            Ok(_) => panic!("expected QueueFullError"),
            Err(e) => e,
        };
        assert!(is_queue_error(&full_err));
        assert!(full_err.downcast_ref::<QueueFullError>().is_some());
        assert_eq!(q.config().max_queue_depth, 1);
        let full_msg = full_err.to_string();
        assert!(full_msg.contains("mutation") && full_msg.contains("max depth 1"));

        let timeout_err = match wait_task.await.unwrap() {
            Ok(_) => panic!("expected QueueWaitTimeoutError"),
            Err(e) => e,
        };
        assert!(is_queue_error(&timeout_err));
        assert!(
            timeout_err
                .downcast_ref::<QueueWaitTimeoutError>()
                .is_some()
        );
        let timeout_msg = timeout_err.to_string();
        assert!(
            timeout_msg.contains("mutation")
                && timeout_msg.contains("timed out")
                && timeout_msg.contains("1 active, 1 queued"),
            "unexpected timeout Display: {timeout_msg}"
        );

        // Cancellation unblocks immediately without leaking slots.
        let (tx, rx) = watch::channel(false);
        let q_cancel = q.clone();
        let cancel_task = tokio::spawn(async move {
            q_cancel
                .acquire(
                    StepQueueRequest {
                        queue_timeout: Some(Duration::from_secs(10)),
                        ..mk_req("r", "pr#1", "cancelled", "mutation")
                    },
                    Some(rx),
                    &|_| {},
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        tx.send(true).unwrap();
        let cancel_err = match cancel_task.await.unwrap() {
            Ok(_) => panic!("expected RunCancelledError"),
            Err(e) => e,
        };
        assert!(is_run_cancelled_error(&cancel_err));
        assert!(cancel_err.to_string().contains("run cancelled:"));
        assert!(!is_queue_error(&anyhow::anyhow!("other")));
        assert!(!is_queue_error(&cancel_err));

        // Pre-cancelled token fails immediately before touching slots.
        let p_pre = q
            .acquire(
                mk_req("r", "pr#1", "pre", "mutation"),
                Some(watch::channel(true).1),
                &|_| {},
            )
            .await;
        assert!(is_run_cancelled_error(&p_pre.err().unwrap()));

        // Releasing p0 lets a fresh waiter acquire cleanly.
        drop(p0);
        let p1 = q
            .acquire(mk_req("r", "pr#1", "fresh", "mutation"), None, &|_| {})
            .await
            .unwrap();
        assert_eq!(q.snapshot().total_in_flight, 1);
        drop(p1);
        assert_eq!(q.snapshot().total_in_flight, 0);
        assert_eq!(q.snapshot().total_queued, 0);
    }

    #[tokio::test]
    async fn sqlite_step_queue_store_recovers_stale_entries() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).await.unwrap();
        let store = Arc::new(SqliteStepQueueStore(cas.clone()));
        store
            .persist_enqueued(&StoredStepQueueEntry {
                ticket_id: "sq_stale".into(),
                run_id: "run_1".into(),
                repo_id: "r".into(),
                pr_key: "pr#1".into(),
                step_id: "mut".into(),
                concurrency_group: "mutation".into(),
                weight: 1,
                state: "QUEUED".into(),
                enqueued_at_unix_ms: 100,
                started_at_unix_ms: None,
            })
            .await
            .unwrap();
        store.mark_running("sq_stale", 200).await.unwrap();
        assert_eq!(
            cas.list_step_queue_entries().await.unwrap()[0].state,
            "RUNNING"
        );
        store
            .persist_enqueued(&StoredStepQueueEntry {
                ticket_id: "sq_remove".into(),
                run_id: "run_2".into(),
                repo_id: "r".into(),
                pr_key: "pr#2".into(),
                step_id: "mut".into(),
                concurrency_group: "mutation".into(),
                weight: 1,
                state: "QUEUED".into(),
                enqueued_at_unix_ms: 150,
                started_at_unix_ms: None,
            })
            .await
            .unwrap();
        assert_eq!(cas.list_step_queue_entries().await.unwrap().len(), 2);
        store.remove("sq_remove").await.unwrap();
        let remaining = cas.list_step_queue_entries().await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].ticket_id, "sq_stale");

        let q = StepConcurrencyQueue::new(StepQueueConfig::default(), store);
        assert_eq!(q.recover_stale().await.unwrap(), 1);
        assert!(cas.list_step_queue_entries().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn in_memory_step_queue_store_tracks_lifecycle_and_recovery() {
        let store = InMemoryStepQueueStore::default();
        for tid in ["t1", "t2"] {
            store
                .persist_enqueued(&StoredStepQueueEntry {
                    ticket_id: tid.into(),
                    run_id: "run_1".into(),
                    repo_id: "r".into(),
                    pr_key: "pr#1".into(),
                    step_id: "s".into(),
                    concurrency_group: "g".into(),
                    weight: 1,
                    state: "QUEUED".into(),
                    enqueued_at_unix_ms: 100,
                    started_at_unix_ms: None,
                })
                .await
                .unwrap();
        }
        {
            let guard = store.entries.lock().unwrap();
            assert_eq!(guard.len(), 2);
            assert_eq!(guard["t1"].state, "QUEUED");
            assert_eq!(guard["t2"].state, "QUEUED");
        }
        store.mark_running("t1", 555).await.unwrap();
        {
            let guard = store.entries.lock().unwrap();
            assert_eq!(guard["t1"].state, "RUNNING");
            assert_eq!(guard["t1"].started_at_unix_ms, Some(555));
            assert_eq!(guard["t2"].state, "QUEUED");
        }
        assert_eq!(store.recover_stale().await.unwrap(), 2);
        assert!(store.entries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn drr_multi_slot_dispatch_group_counts_waited_ms_drop_and_cancel_isolation() {
        // Multi-slot DRR across two simultaneous open slots + group_counts matrix.
        let q = Arc::new(StepConcurrencyQueue::new(
            StepQueueConfig {
                group_limits: BTreeMap::from([("g".into(), 2)]),
                drr_quantum: 1,
                queue_wait_timeout: Duration::from_secs(1),
                ..StepQueueConfig::default()
            },
            Arc::new(InMemoryStepQueueStore::default()),
        ));
        assert_eq!(q.group_counts("missing"), (0, 0));

        let p0 = q
            .acquire(
                StepQueueRequest {
                    pipeline_limit: Some(1),
                    ..mk_req("repo-0", "pr#0", "hold", "g")
                },
                None,
                &|_| {},
            )
            .await
            .unwrap();
        let barrier = Arc::new(Notify::new());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(String, u64)>();
        let mut tasks = Vec::new();
        for (repo, step, plim) in [
            ("repo-a", "a1", 1),
            ("repo-a", "a2", 2),
            ("repo-b", "b1", 2),
        ] {
            let q_c = q.clone();
            let b_c = barrier.clone();
            let tx_c = tx.clone();
            tasks.push(tokio::spawn(async move {
                let permit = q_c
                    .acquire(
                        StepQueueRequest {
                            pipeline_limit: Some(plim),
                            ..mk_req(repo, "pr#1", step, "g")
                        },
                        None,
                        &|_| {},
                    )
                    .await
                    .unwrap();
                let waited = permit.waited_ms();
                tx_c.send((step.to_string(), waited)).unwrap();
                drop(tx_c);
                let _ = tokio::time::timeout(Duration::from_secs(2), b_c.notified()).await;
                permit.release_async().await;
            }));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(tx);
        assert_eq!(q.group_counts("g"), (1, 3));
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(p0);

        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(first.1 > 0 && second.1 > 0);
        let first_two: HashSet<String> = [first.0, second.0].into_iter().collect();
        assert_eq!(
            first_two,
            HashSet::from(["a1".to_string(), "b1".to_string()])
        );
        barrier.notify_waiters();
        let third = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(third.0, "a2");
        barrier.notify_waiters();
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(q.group_counts("g"), (0, 0));

        // Verify (2, 2) group_counts kills all constant-return mutants.
        let q2 = Arc::new(StepConcurrencyQueue::new(
            StepQueueConfig {
                group_limits: BTreeMap::from([("g2".into(), 2)]),
                queue_wait_timeout: Duration::from_secs(1),
                ..StepQueueConfig::default()
            },
            Arc::new(InMemoryStepQueueStore::default()),
        ));
        let h1 = q2
            .acquire(mk_req("r", "p", "h1", "g2"), None, &|_| {})
            .await
            .unwrap();
        let h2 = q2
            .acquire(mk_req("r", "p", "h2", "g2"), None, &|_| {})
            .await
            .unwrap();
        let q2_w1 = q2.clone();
        let w1 = tokio::spawn(async move {
            let _ = q2_w1
                .acquire(mk_req("r", "p", "w1", "g2"), None, &|_| {})
                .await;
        });
        let q2_w2 = q2.clone();
        let w2 = tokio::spawn(async move {
            let _ = q2_w2
                .acquire(mk_req("r", "p", "w2", "g2"), None, &|_| {})
                .await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(q2.group_counts("g2"), (2, 2));
        drop(h1);
        drop(h2);
        w1.await.unwrap();
        w2.await.unwrap();

        // Verify synchronous release_async vs async Drop::spawn_store_remove, plus cancel isolation.
        let store = Arc::new(InMemoryStepQueueStore::default());
        let q3 = Arc::new(StepConcurrencyQueue::new(
            StepQueueConfig {
                group_limits: BTreeMap::from([("g3".into(), 1)]),
                queue_wait_timeout: Duration::from_secs(1),
                ..StepQueueConfig::default()
            },
            store.clone(),
        ));
        let p_hold = q3
            .acquire(mk_req("repo-1", "pr#1", "hold", "g3"), None, &|_| {})
            .await
            .unwrap();
        let q3_rel = q3.clone();
        let t_rel = tokio::spawn(async move {
            q3_rel
                .acquire(mk_req("repo-1", "pr#1", "rel", "g3"), None, &|_| {})
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(store.entries.lock().unwrap().len(), 1);
        drop(p_hold);
        let p_rel = t_rel.await.unwrap();
        assert!(p_rel.waited_ms() > 0);
        p_rel.release_async().await;
        // Must already be removed synchronously by release_async (no extra await/yield).
        assert!(store.entries.lock().unwrap().is_empty());

        let p_hold2 = q3
            .acquire(mk_req("repo-1", "pr#1", "hold2", "g3"), None, &|_| {})
            .await
            .unwrap();
        let q3_drop = q3.clone();
        let t_drop = tokio::spawn(async move {
            q3_drop
                .acquire(mk_req("repo-1", "pr#1", "drp", "g3"), None, &|_| {})
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(store.entries.lock().unwrap().len(), 1);
        drop(p_hold2);
        let p_drop = t_drop.await.unwrap();
        drop(p_drop);
        for _ in 0..20 {
            if store.entries.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(store.entries.lock().unwrap().is_empty());

        // Cancel waiter A while waiter B shares the group: waiter B must still acquire.
        let p_hold3 = q3
            .acquire(mk_req("repo-0", "pr#0", "hold3", "g3"), None, &|_| {})
            .await
            .unwrap();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let q3_a = q3.clone();
        let waiter_a = tokio::spawn(async move {
            q3_a.acquire(
                mk_req("repo-1", "pr#1", "a", "g3"),
                Some(cancel_rx),
                &|_| {},
            )
            .await
        });
        let q3_b = q3.clone();
        let waiter_b = tokio::spawn(async move {
            q3_b.acquire(mk_req("repo-2", "pr#2", "b", "g3"), None, &|_| {})
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        cancel_tx.send(true).unwrap();
        let err_a = match waiter_a.await.unwrap() {
            Ok(_) => panic!("expected RunCancelledError"),
            Err(e) => e,
        };
        assert!(is_run_cancelled_error(&err_a));
        drop(p_hold3);
        let p_b = waiter_b.await.unwrap();
        assert_eq!(p_b.group(), "g3");
        p_b.release_async().await;
    }

    #[tokio::test]
    async fn pr_r1_prunes_empty_concurrency_groups_on_release_and_cancel() {
        let store = Arc::new(InMemoryStepQueueStore::default());
        let q = Arc::new(StepConcurrencyQueue::new(
            StepQueueConfig {
                group_limits: BTreeMap::from([("grp-rel".into(), 1), ("grp-cancel".into(), 1)]),
                queue_wait_timeout: Duration::from_secs(1),
                ..StepQueueConfig::default()
            },
            store,
        ));
        let p = q
            .acquire(mk_req("repo-1", "pr#1", "run-1", "grp-rel"), None, &|_| {})
            .await
            .unwrap();
        assert!(q.state.lock().unwrap().groups.contains_key("grp-rel"));
        p.release_async().await;
        assert!(
            !q.state.lock().unwrap().groups.contains_key("grp-rel"),
            "empty group entry must be pruned on release"
        );

        let hold = q
            .acquire(
                mk_req("repo-0", "pr#0", "hold", "grp-cancel"),
                None,
                &|_| {},
            )
            .await
            .unwrap();
        let (tx, rx) = watch::channel(false);
        let qc = q.clone();
        let waiter = tokio::spawn(async move {
            qc.acquire(
                mk_req("repo-2", "pr#2", "waiter", "grp-cancel"),
                Some(rx),
                &|_| {},
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(q.state.lock().unwrap().groups.contains_key("grp-cancel"));
        tx.send(true).unwrap();
        let _ = waiter.await.unwrap();
        assert!(q.state.lock().unwrap().groups.contains_key("grp-cancel"));
        hold.release_async().await;
        assert!(
            !q.state.lock().unwrap().groups.contains_key("grp-cancel"),
            "empty group entry must be pruned once last waiter cancelled and holder released"
        );
        assert!(q.state.lock().unwrap().groups.is_empty());

        // Releasing 1 of 2 active holders keeps group entry until the final holder releases.
        let q2 = Arc::new(StepConcurrencyQueue::new(
            StepQueueConfig {
                group_limits: BTreeMap::from([("grp-2".into(), 2)]),
                queue_wait_timeout: Duration::from_secs(1),
                ..StepQueueConfig::default()
            },
            Arc::new(InMemoryStepQueueStore::default()),
        ));
        let p1 = q2
            .acquire(mk_req("repo-1", "pr#1", "r1", "grp-2"), None, &|_| {})
            .await
            .unwrap();
        let p2 = q2
            .acquire(mk_req("repo-2", "pr#2", "r2", "grp-2"), None, &|_| {})
            .await
            .unwrap();
        p1.release_async().await;
        assert!(
            q2.state.lock().unwrap().groups.contains_key("grp-2"),
            "group entry must remain while another holder is in_flight"
        );
        p2.release_async().await;
        assert!(!q2.state.lock().unwrap().groups.contains_key("grp-2"));
    }

    #[tokio::test]
    async fn issue_427_step_concurrency_queue_try_acquire_respects_limit_and_waiters() {
        let q = Arc::new(StepConcurrencyQueue::new(
            StepQueueConfig {
                group_limits: BTreeMap::from([("shared".into(), 1)]),
                queue_wait_timeout: Duration::from_secs(2),
                ..StepQueueConfig::default()
            },
            Arc::new(InMemoryStepQueueStore::default()),
        ));

        let p1 = q
            .try_acquire("shared", Some(1))
            .expect("free slot must succeed immediately");
        assert_eq!(q.snapshot().total_in_flight, 1);
        assert!(
            q.try_acquire("shared", Some(1)).is_none(),
            "full group must return None"
        );

        let q_wait = Arc::clone(&q);
        let waiter = tokio::spawn(async move {
            q_wait
                .acquire(mk_req("repo-2", "pr#2", "r2", "shared"), None, &|_| {})
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(q.snapshot().total_queued, 1);
        assert!(
            q.try_acquire("shared", Some(2)).is_none(),
            "queued waiter ahead must block try_acquire even with higher pipeline limit"
        );

        p1.release_async().await;
        let p2 = waiter.await.unwrap();
        assert_eq!(q.snapshot().total_in_flight, 1);
        assert_eq!(q.snapshot().total_queued, 0);
        p2.release_async().await;
        assert_eq!(q.snapshot().total_in_flight, 0);

        let p3 = q
            .try_acquire("shared", Some(1))
            .expect("releasing last holder must restore immediate try_acquire");
        p3.release_async().await;
        assert_eq!(q.snapshot().total_in_flight, 0);
    }

    #[test]
    fn issue_306_queue_and_cancel_classifiers_walk_error_chains() {
        let full = anyhow::Error::new(QueueFullError {
            group: "mutation".into(),
            max_depth: 8,
        });
        assert!(is_queue_error(&full));
        assert!(!is_run_cancelled_error(&full));
        let full_wrapped = full.context("outer").context("top");
        assert!(is_queue_error(&full_wrapped));
        assert!(!is_run_cancelled_error(&full_wrapped));

        let timeout = anyhow::Error::new(QueueWaitTimeoutError {
            group: "mutation".into(),
            timeout_ms: 1000,
            active: 2,
            queued: 1,
        });
        assert!(is_queue_error(&timeout));
        let timeout_wrapped = timeout.context("step admission").context("wave");
        assert!(is_queue_error(&timeout_wrapped));
        assert!(!is_run_cancelled_error(&timeout_wrapped));

        let cancelled = anyhow::Error::new(RunCancelledError {
            reason: "superseded".into(),
        });
        assert!(is_run_cancelled_error(&cancelled));
        assert!(!is_queue_error(&cancelled));
        let cancelled_wrapped = cancelled.context("during step").context("poller");
        assert!(is_run_cancelled_error(&cancelled_wrapped));
        assert!(!is_queue_error(&cancelled_wrapped));

        let unrelated = anyhow::anyhow!("io failure").context("outer");
        assert!(!is_queue_error(&unrelated));
        assert!(!is_run_cancelled_error(&unrelated));
    }
}
