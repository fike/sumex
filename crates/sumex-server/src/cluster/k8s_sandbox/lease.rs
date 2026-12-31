// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::cluster::k8s_lease_fairness::{PoolBWaitDeadlines, select_next_waiter_ticket};

pub(in crate::cluster) struct ClaimsInFlightGuard(Arc<AtomicU64>);

impl ClaimsInFlightGuard {
    pub(in crate::cluster) fn enter(counter: Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for ClaimsInFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(in crate::cluster) const LEASE_PROBE_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

pub(in crate::cluster) struct WaiterCountGuard {
    counter: Arc<AtomicUsize>,
    wake_on_empty: Option<Arc<Notify>>,
}

impl WaiterCountGuard {
    pub(in crate::cluster) fn enter_with_notify(
        counter: Arc<AtomicUsize>,
        wake_on_empty: Arc<Notify>,
    ) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter,
            wake_on_empty: Some(wake_on_empty),
        }
    }
}

impl Drop for WaiterCountGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1
            && let Some(ref notify) = self.wake_on_empty
        {
            notify.notify_waiters();
        }
    }
}

pub(in crate::cluster) struct InFlightStepGuard(Arc<AtomicUsize>);

impl InFlightStepGuard {
    pub(in crate::cluster) fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for InFlightStepGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(in crate::cluster) struct PendingClaimGuard {
    lease: Arc<RunSandboxLease>,
    armed: bool,
}

impl PendingClaimGuard {
    pub(in crate::cluster) fn enter(lease: Arc<RunSandboxLease>) -> Self {
        Self { lease, armed: true }
    }

    pub(in crate::cluster) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingClaimGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        {
            let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
            inner.pending_claims = inner.pending_claims.saturating_sub(1);
        }
        self.lease.notify.notify_waiters();
    }
}

pub(in crate::cluster) struct LeaseSlotGuard {
    _permit: Option<OwnedSemaphorePermit>,
    _in_flight: Option<InFlightStepGuard>,
    lease: Arc<RunSandboxLease>,
    evict_target: Option<(Arc<ActiveRunClaim>, ClaimCleanupTaskList)>,
    notify_on_drop: bool,
}

impl LeaseSlotGuard {
    pub(in crate::cluster) fn new(
        permit: Option<OwnedSemaphorePermit>,
        in_flight: InFlightStepGuard,
        lease: Arc<RunSandboxLease>,
    ) -> Self {
        Self {
            _permit: permit,
            _in_flight: Some(in_flight),
            lease,
            evict_target: None,
            notify_on_drop: true,
        }
    }

    pub(in crate::cluster) fn with_idle_eviction(
        mut self,
        active: Arc<ActiveRunClaim>,
        cleanup_tasks: ClaimCleanupTaskList,
    ) -> Self {
        self.evict_target = Some((active, cleanup_tasks));
        self
    }

    pub(in crate::cluster) fn suppress_notify(&mut self) {
        self.notify_on_drop = false;
    }
}

impl Drop for LeaseSlotGuard {
    fn drop(&mut self) {
        drop(self._permit.take());
        drop(self._in_flight.take());
        let mut evicted_idle: Option<(Arc<ActiveRunClaim>, ClaimCleanupTaskList)> = None;
        if let Some((active, cleanup_tasks)) = self.evict_target.take()
            && active.evict_when_idle.load(Ordering::Acquire)
            && active.in_flight_steps.load(Ordering::Acquire) == 0
        {
            let evicted = {
                let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
                if active.in_flight_steps.load(Ordering::Acquire) == 0 {
                    let removed = inner
                        .active
                        .iter()
                        .position(|cur| Arc::ptr_eq(cur, &active))
                        .map(|pos| inner.active.swap_remove(pos));
                    if removed.is_some() {
                        inner.progress_epoch = inner.progress_epoch.saturating_add(1);
                    }
                    removed
                } else {
                    None
                }
            };
            if let Some(ev) = evicted {
                if let Some(ref sem) = ev.dispatch_slots {
                    sem.close();
                }
                evicted_idle = Some((ev, cleanup_tasks));
            }
        }
        if let Some((ev, cleanup_tasks)) = evicted_idle {
            self.lease.notify.notify_waiters();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let task = handle.spawn(cleanup_active_claim_arc(ev));
                register_cleanup_task(&cleanup_tasks, task);
            }
        } else if self.notify_on_drop {
            {
                let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
                inner.progress_epoch = inner.progress_epoch.saturating_add(1);
            }
            self.lease.notify.notify_waiters();
        }
    }
}

pub(in crate::cluster) fn should_listen_global_permit(total: usize, max_for_run: usize) -> bool {
    total < max_for_run
}

pub(in crate::cluster) fn can_scale_out_run_lease(
    active_len: usize,
    pending_claims: usize,
    max_for_run: usize,
    claim_waiters: usize,
) -> bool {
    active_len.saturating_add(pending_claims) < max_for_run && claim_waiters == 0
}

pub(in crate::cluster) fn should_yield_surplus_claim(
    active_len: usize,
    claim_in_flight_steps: usize,
    claim_waiters: usize,
    lease_waiters_empty: bool,
) -> bool {
    claim_in_flight_steps == 1
        && claim_waiters > 0
        && (active_len > 1 || (active_len == 1 && lease_waiters_empty))
}

pub(in crate::cluster) struct LeaseWaiterTicketGuard {
    lease: Arc<RunSandboxLease>,
    pub(in crate::cluster) ticket: Option<u64>,
}

impl LeaseWaiterTicketGuard {
    pub(in crate::cluster) fn new(lease: Arc<RunSandboxLease>) -> Self {
        Self {
            lease,
            ticket: None,
        }
    }

    pub(in crate::cluster) fn ensure_enqueued(
        &mut self,
        inner: &mut RunLeaseInner,
        step_timeout_ms: u64,
        priority_rank: u8,
    ) {
        if self.ticket.is_none() {
            let t = inner.next_waiter_ticket;
            inner.next_waiter_ticket = inner.next_waiter_ticket.saturating_add(1);
            inner.waiter_queue.push_back(LeaseWaiter::with_priority(
                t,
                step_timeout_ms,
                priority_rank,
            ));
            self.ticket = Some(t);
        }
    }

    pub(in crate::cluster) fn clear(&mut self, inner: &mut RunLeaseInner) -> bool {
        if let Some(t) = self.ticket.take() {
            claim_waiter_ticket(&mut inner.waiter_queue, t)
        } else {
            false
        }
    }
}

impl Drop for LeaseWaiterTicketGuard {
    fn drop(&mut self) {
        if let Some(t) = self.ticket.take() {
            let removed = {
                let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
                remove_waiter_ticket(&mut inner.waiter_queue, t)
            };
            if removed {
                self.lease.notify.notify_waiters();
            }
        }
    }
}

pub(in crate::cluster) struct ActiveLongStepGuard {
    lease: Arc<RunSandboxLease>,
    entry_id: Option<u64>,
}

impl ActiveLongStepGuard {
    pub(in crate::cluster) fn enter_locked(
        inner: &mut RunLeaseInner,
        lease: Arc<RunSandboxLease>,
        step_timeout_ms: u64,
        wait_timeout: Duration,
        deadline: Instant,
    ) -> Self {
        if !is_explicit_long_running_step(step_timeout_ms, wait_timeout) {
            return Self {
                lease,
                entry_id: None,
            };
        }
        let entry_id = inner.next_active_long_step_id;
        inner.next_active_long_step_id = inner.next_active_long_step_id.saturating_add(1);
        inner.active_long_step_deadlines.push((entry_id, deadline));
        Self {
            lease,
            entry_id: Some(entry_id),
        }
    }

    #[cfg(test)]
    pub(in crate::cluster) fn enter(
        lease: Arc<RunSandboxLease>,
        step_timeout_ms: u64,
        wait_timeout: Duration,
        deadline: Instant,
    ) -> Self {
        let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
        Self::enter_locked(
            &mut inner,
            Arc::clone(&lease),
            step_timeout_ms,
            wait_timeout,
            deadline,
        )
    }
}

impl Drop for ActiveLongStepGuard {
    fn drop(&mut self) {
        if let Some(id) = self.entry_id.take() {
            let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
            inner
                .active_long_step_deadlines
                .retain(|&(existing_id, _)| existing_id != id);
        }
    }
}

pub(in crate::cluster) fn push_cleanup_task_pruned(
    list: &mut Vec<tokio::task::JoinHandle<()>>,
    task: tokio::task::JoinHandle<()>,
) {
    list.retain(|h| !h.is_finished());
    list.push(task);
}

pub(in crate::cluster) fn update_surplus_claim_drain_state(
    active_claims: &[Arc<ActiveRunClaim>],
    current: &Arc<ActiveRunClaim>,
    in_flight: usize,
    waiters: usize,
) {
    let other_non_draining = active_claims
        .iter()
        .filter(|c| !Arc::ptr_eq(c, current) && !c.draining_for_yield.load(Ordering::Acquire))
        .count();
    if should_drain_surplus_claim(other_non_draining, in_flight, waiters) {
        current.draining_for_yield.store(true, Ordering::Release);
    } else if waiters == 0 && !current.evict_when_idle.load(Ordering::Acquire) {
        current.draining_for_yield.store(false, Ordering::Release);
    }
}

pub(in crate::cluster) fn should_drain_surplus_claim(
    other_non_draining_claims: usize,
    claim_in_flight_steps: usize,
    claim_waiters: usize,
) -> bool {
    other_non_draining_claims > 0 && claim_in_flight_steps > 1 && claim_waiters > 0
}

pub(in crate::cluster) fn select_claim_with_free_slot(
    active: &[Arc<ActiveRunClaim>],
) -> Option<(Arc<ActiveRunClaim>, Option<OwnedSemaphorePermit>)> {
    let mut ranked: Vec<(usize, usize, &Arc<ActiveRunClaim>)> = active
        .iter()
        .enumerate()
        .filter(|(_, claim)| !claim.draining_for_yield.load(Ordering::Acquire))
        .map(|(idx, claim)| (claim.in_flight_steps.load(Ordering::Acquire), idx, claim))
        .collect();
    ranked.sort_by_key(|(in_flight, idx, _)| (*in_flight, *idx));
    for (_, _, claim) in ranked {
        if let Some(ref sem) = claim.dispatch_slots {
            if let Ok(permit) = Arc::clone(sem).try_acquire_owned() {
                return Some((Arc::clone(claim), Some(permit)));
            }
        } else {
            return Some((Arc::clone(claim), None));
        }
    }
    None
}

pub(in crate::cluster) struct ActiveRunClaim {
    pub(in crate::cluster) claim_name: String,
    pub(in crate::cluster) sandbox_name: String,
    pub(in crate::cluster) client: pb::worker_node_service_client::WorkerNodeServiceClient<Channel>,
    pub(in crate::cluster) dispatch_slots: Option<Arc<Semaphore>>,
    pub(in crate::cluster) in_flight_steps: Arc<AtomicUsize>,
    pub(in crate::cluster) draining_for_yield: AtomicBool,
    pub(in crate::cluster) evict_when_idle: AtomicBool,
    pub(in crate::cluster) in_flight_guard: std::sync::Mutex<Option<ClaimsInFlightGuard>>,
    pub(in crate::cluster) guard: std::sync::Mutex<Option<SandboxClaimGuard>>,
}

impl ActiveRunClaim {
    pub(in crate::cluster) async fn cleanup(&self) {
        if let Some(ref sem) = self.dispatch_slots {
            sem.close();
        }
        let guard = self.guard.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(guard) = guard {
            guard.cleanup().await;
        }
        let in_flight = self
            .in_flight_guard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        drop(in_flight);
    }
}

pub(in crate::cluster) fn dispatch_slots_for_worker(max_slots: u32) -> Arc<Semaphore> {
    let n = usize::try_from(max_slots).unwrap_or(1).max(1);
    Arc::new(Semaphore::new(n))
}

pub(in crate::cluster) async fn cleanup_active_claim_arc(active: Arc<ActiveRunClaim>) {
    active.cleanup().await;
}

#[derive(Default)]
pub(in crate::cluster) struct RunLeaseInner {
    pub(in crate::cluster) released: bool,
    pub(in crate::cluster) active: Vec<Arc<ActiveRunClaim>>,
    pub(in crate::cluster) pending_claims: usize,
    pub(in crate::cluster) progress_epoch: u64,
    pub(in crate::cluster) next_waiter_ticket: u64,
    pub(in crate::cluster) waiter_queue: VecDeque<LeaseWaiter>,
    pub(in crate::cluster) next_active_long_step_id: u64,
    pub(in crate::cluster) active_long_step_deadlines: Vec<(u64, Instant)>,
}

impl RunLeaseInner {
    pub(in crate::cluster) fn soonest_active_long_step_deadline(&self) -> Option<Instant> {
        self.active_long_step_deadlines
            .iter()
            .map(|&(_, dl)| dl)
            .min()
    }
}

#[derive(Default)]
pub(in crate::cluster) struct RunSandboxLease {
    pub(in crate::cluster) state: std::sync::Mutex<RunLeaseInner>,
    pub(in crate::cluster) notify: Notify,
}

pub(in crate::cluster) struct RemoteStepRpcArgs<'a> {
    pub(in crate::cluster) sandbox_name: &'a str,
    pub(in crate::cluster) workspace_root: &'a Path,
    pub(in crate::cluster) step: &'a StepSpec,
    pub(in crate::cluster) ctx: &'a StepDispatchContext,
    pub(in crate::cluster) files: Vec<pb::WorkspaceFileEntry>,
    pub(in crate::cluster) ws_token: String,
    pub(in crate::cluster) vm_boot_ms: u64,
    pub(in crate::cluster) execute_timeout: Duration,
}

pub(in crate::cluster) fn step_allows_run_scoped_lease(
    step: &StepSpec,
    ctx: &StepDispatchContext,
    enabled: bool,
) -> bool {
    enabled
        && ctx
            .run_id
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty())
        && step.stage != Stage::Release
        && step.isolation != IsolationTier::EphemeralVm
}

impl K8sSandboxPoolRunner {
    pub(in crate::cluster) fn record_lease_reuse(&self) {
        if let Some(m) = self
            .metrics
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            m.record_pool_b_lease_reuse();
        }
    }

    pub(crate) async fn has_run_lease(&self, run_id: &str) -> bool {
        self.run_leases.lock().await.contains_key(run_id)
    }

    #[cfg(test)]
    pub(crate) async fn hold_run_leases_lock_for_test(&self) -> impl Drop {
        Arc::clone(&self.run_leases).lock_owned().await
    }

    /// Temporarily evicts active cached `SandboxClaim`s for `run_id` without marking the
    /// run lease permanently released, avoiding mixed-wave poisoning when a strict step needs
    /// the sole concurrency permit.
    pub(in crate::cluster) async fn evict_run_lease_claim(&self, run_id: &str) {
        let lease = {
            let map = self.run_leases.lock().await;
            map.get(run_id).cloned()
        };
        if let Some(lease) = lease {
            let drained: Vec<Arc<ActiveRunClaim>> = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                let mut idle = Vec::new();
                inner.active.retain(|claim| {
                    if claim.in_flight_steps.load(Ordering::Acquire) == 0 {
                        idle.push(Arc::clone(claim));
                        false
                    } else {
                        true
                    }
                });
                idle
            };
            if !drained.is_empty() {
                lease.notify.notify_waiters();
                for active in drained {
                    cleanup_active_claim_arc(active).await;
                }
            }
        }
    }

    /// Releases and deletes any active run-scoped Pool B `SandboxClaim`s held for `run_id`.
    pub async fn release_run_lease(&self, run_id: &str) {
        let lease = {
            let mut map = self.run_leases.lock().await;
            map.remove(run_id)
        };
        if let Some(lease) = lease {
            let drained: Vec<Arc<ActiveRunClaim>> = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                inner.released = true;
                std::mem::take(&mut inner.active)
            };
            lease.notify.notify_waiters();
            for active in drained {
                cleanup_active_claim_arc(active).await;
            }
        }
    }

    /// Spawns asynchronous release of a run-scoped Pool B lease and registers it with `cleanup_tasks`.
    pub fn spawn_release_run_lease(self: &Arc<Self>, run_id: String) {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let pool_b = Arc::clone(self);
                let tasks = self.cleanup_tasks.clone();
                let join = handle.spawn(async move {
                    pool_b.release_run_lease(&run_id).await;
                });
                register_cleanup_task(&tasks, join);
            }
            Err(_) => {
                warn!(
                    run_id = %run_id,
                    "RunLeaseScopeGuard dropped outside active Tokio runtime; skipping async lease cleanup"
                );
            }
        }
    }

    pub(in crate::cluster) async fn execute_with_run_lease(
        &self,
        run_id: &str,
        workspace_root: &Path,
        step: &StepSpec,
        ctx: &StepDispatchContext,
        files: Vec<pb::WorkspaceFileEntry>,
        ws_token: String,
    ) -> Result<StepExecutionOutput, RunnerError> {
        enum AcquireAction {
            ProbeExisting {
                candidate: Arc<ActiveRunClaim>,
                slot_guard: LeaseSlotGuard,
                active_long_guard: ActiveLongStepGuard,
            },
            BootNew {
                pre_acquired_permit: Option<OwnedSemaphorePermit>,
                pending_guard: PendingClaimGuard,
            },
            Wait {
                listen_global: bool,
                soonest_active: Option<Instant>,
            },
        }

        let lease = {
            let mut map = self.run_leases.lock().await;
            map.entry(run_id.to_string())
                .or_insert_with(|| Arc::new(RunSandboxLease::default()))
                .clone()
        };
        let execute_timeout =
            compute_execute_rpc_timeout(step.resources.timeout_ms, self.rpc_timeout_overhead);
        let wait_timeout = if self.claim_queue_timeout.is_zero() {
            self.cfg.claim_timeout.max(Duration::from_secs(30))
        } else {
            self.claim_queue_timeout
        };
        let wait_start = Instant::now();
        let mut deadlines = PoolBWaitDeadlines::new(wait_start, wait_timeout);
        let mut observed_progress_epoch = lease
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .progress_epoch;
        let mut waiter_ticket = LeaseWaiterTicketGuard::new(Arc::clone(&lease));

        let mut held_concurrency_permit: Option<sumex_runner::ConcurrencyPermitGuard> = None;
        let mut gate_wait_elapsed = Duration::ZERO;
        let (active, vm_boot_ms, mut slot_guard, _active_long_guard) = loop {
            let lease_notified = lease.notify.notified();
            tokio::pin!(lease_notified);
            lease_notified.as_mut().enable();
            let global_notified = self.global_permit_notify.notified();
            tokio::pin!(global_notified);
            global_notified.as_mut().enable();

            let (action, wake_waiters) = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                if inner.released {
                    return Err(RunnerError::Remote(format!(
                        "Pool B run-scoped lease for run '{run_id}' was already released"
                    )));
                }
                let has_concurrency_permit = held_concurrency_permit.is_some();
                if !has_concurrency_permit && !inner.waiter_queue.is_empty() {
                    waiter_ticket.ensure_enqueued(
                        &mut inner,
                        step.resources.timeout_ms,
                        step.priority.rank(),
                    );
                }
                let turn_ok = select_next_waiter_ticket(&inner.waiter_queue)
                    .is_none_or(|next| waiter_ticket.ticket == Some(next));
                if (has_concurrency_permit || turn_ok)
                    && let Some((candidate, permit)) = select_claim_with_free_slot(&inner.active)
                {
                    let has_more = waiter_ticket.clear(&mut inner);
                    let step_guard =
                        InFlightStepGuard::enter(Arc::clone(&candidate.in_flight_steps));
                    let active_long_guard = ActiveLongStepGuard::enter_locked(
                        &mut inner,
                        Arc::clone(&lease),
                        step.resources.timeout_ms,
                        wait_timeout,
                        Instant::now() + execute_timeout,
                    );
                    (
                        AcquireAction::ProbeExisting {
                            candidate: Arc::clone(&candidate),
                            slot_guard: LeaseSlotGuard::new(permit, step_guard, Arc::clone(&lease))
                                .with_idle_eviction(candidate, Arc::clone(&self.cleanup_tasks)),
                            active_long_guard,
                        },
                        has_more,
                    )
                } else {
                    let max_for_run = self.effective_max_claims_per_run();
                    let active_len = inner.active.len();
                    let pending = inner.pending_claims;
                    let total = active_len.saturating_add(pending);
                    let waiters = self.claim_waiters.load(Ordering::Acquire);
                    if turn_ok && total == 0 {
                        let has_more = waiter_ticket.clear(&mut inner);
                        inner.pending_claims = inner.pending_claims.saturating_add(1);
                        (
                            AcquireAction::BootNew {
                                pre_acquired_permit: None,
                                pending_guard: PendingClaimGuard::enter(Arc::clone(&lease)),
                            },
                            has_more,
                        )
                    } else if turn_ok
                        && can_scale_out_run_lease(active_len, pending, max_for_run, waiters)
                    {
                        if self.shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                            return Err(RunnerError::Remote(format!(
                                "server shutting down while waiting for Pool B slot for run '{run_id}'"
                            )));
                        }
                        match Arc::clone(&self.claim_semaphore).try_acquire_owned() {
                            Ok(pre_permit) => {
                                let has_more = waiter_ticket.clear(&mut inner);
                                inner.pending_claims = inner.pending_claims.saturating_add(1);
                                (
                                    AcquireAction::BootNew {
                                        pre_acquired_permit: Some(pre_permit),
                                        pending_guard: PendingClaimGuard::enter(Arc::clone(&lease)),
                                    },
                                    has_more,
                                )
                            }
                            Err(_) => {
                                waiter_ticket.ensure_enqueued(
                                    &mut inner,
                                    step.resources.timeout_ms,
                                    step.priority.rank(),
                                );
                                (
                                    AcquireAction::Wait {
                                        listen_global: true,
                                        soonest_active: inner.soonest_active_long_step_deadline(),
                                    },
                                    false,
                                )
                            }
                        }
                    } else {
                        waiter_ticket.ensure_enqueued(
                            &mut inner,
                            step.resources.timeout_ms,
                            step.priority.rank(),
                        );
                        (
                            AcquireAction::Wait {
                                listen_global: should_listen_global_permit(total, max_for_run),
                                soonest_active: inner.soonest_active_long_step_deadline(),
                            },
                            false,
                        )
                    }
                }
            };
            if wake_waiters {
                lease.notify.notify_waiters();
            }

            match action {
                AcquireAction::ProbeExisting {
                    candidate,
                    mut slot_guard,
                    active_long_guard,
                } => {
                    if self.probe_existing_claim_ping(&candidate).await {
                        if let Some(ref gate) = ctx.concurrency_gate
                            && held_concurrency_permit.is_none()
                        {
                            match gate.try_acquire()? {
                                Some(p) => held_concurrency_permit = Some(p),
                                None => {
                                    drop(active_long_guard);
                                    drop(slot_guard);
                                    drop(candidate);
                                    let g_start = Instant::now();
                                    let p = gate.acquire().await?;
                                    gate_wait_elapsed =
                                        gate_wait_elapsed.saturating_add(g_start.elapsed());
                                    held_concurrency_permit = Some(p);
                                    continue;
                                }
                            }
                        }
                        self.record_lease_reuse();
                        break (candidate, 0u64, slot_guard, active_long_guard);
                    }
                    drop(held_concurrency_permit.take());
                    drop(active_long_guard);
                    let evicted = {
                        let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                        inner
                            .active
                            .iter()
                            .position(|cur| Arc::ptr_eq(cur, &candidate))
                            .map(|pos| inner.active.swap_remove(pos))
                    };
                    if let Some(ref sem) = candidate.dispatch_slots {
                        sem.close();
                    }
                    slot_guard.suppress_notify();
                    drop(slot_guard);
                    drop(candidate);
                    if let Some(evicted) = evicted {
                        cleanup_active_claim_arc(evicted).await;
                    }
                    lease.notify.notify_waiters();
                }
                AcquireAction::BootNew {
                    pre_acquired_permit,
                    mut pending_guard,
                } => {
                    // Never hold a concurrency group permit idle during a Kata VM boot.
                    drop(held_concurrency_permit.take());
                    let (fresh, boot_ms) = self
                        .acquire_new_active_claim_with_permit(true, pre_acquired_permit)
                        .await?;
                    let arc = Arc::new(fresh);
                    let permit = if let Some(ref sem) = arc.dispatch_slots {
                        match Arc::clone(sem).try_acquire_owned() {
                            Ok(p) => Some(p),
                            Err(_) => {
                                cleanup_active_claim_arc(arc).await;
                                return Err(RunnerError::Remote(format!(
                                    "new Pool B claim for run '{run_id}' had no available slot"
                                )));
                            }
                        }
                    } else {
                        None
                    };
                    let step_guard = InFlightStepGuard::enter(Arc::clone(&arc.in_flight_steps));
                    let mut slot_guard =
                        LeaseSlotGuard::new(permit, step_guard, Arc::clone(&lease))
                            .with_idle_eviction(Arc::clone(&arc), Arc::clone(&self.cleanup_tasks));
                    let (released, active_long_guard) = {
                        let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                        inner.pending_claims = inner.pending_claims.saturating_sub(1);
                        pending_guard.disarm();
                        if inner.released {
                            (true, None)
                        } else {
                            inner.active.push(Arc::clone(&arc));
                            inner.progress_epoch = inner.progress_epoch.saturating_add(1);
                            let lg = ActiveLongStepGuard::enter_locked(
                                &mut inner,
                                Arc::clone(&lease),
                                step.resources.timeout_ms,
                                wait_timeout,
                                Instant::now() + execute_timeout,
                            );
                            (false, Some(lg))
                        }
                    };
                    if released {
                        slot_guard.suppress_notify();
                        drop(slot_guard);
                        cleanup_active_claim_arc(arc).await;
                        lease.notify.notify_waiters();
                        return Err(RunnerError::Remote(format!(
                            "Pool B run-scoped lease for run '{run_id}' was already released"
                        )));
                    }
                    lease.notify.notify_waiters();
                    let Some(active_long_guard) = active_long_guard else {
                        return Err(RunnerError::Remote(format!(
                            "Pool B run-scoped lease for run '{run_id}' was already released"
                        )));
                    };
                    if let Some(ref gate) = ctx.concurrency_gate {
                        match gate.try_acquire()? {
                            Some(p) => held_concurrency_permit = Some(p),
                            None => {
                                drop(active_long_guard);
                                drop(slot_guard);
                                drop(arc);
                                let g_start = Instant::now();
                                let p = gate.acquire().await?;
                                gate_wait_elapsed =
                                    gate_wait_elapsed.saturating_add(g_start.elapsed());
                                held_concurrency_permit = Some(p);
                                continue;
                            }
                        }
                    }
                    break (arc, boot_ms, slot_guard, active_long_guard);
                }
                AcquireAction::Wait {
                    listen_global,
                    soonest_active,
                } => {
                    drop(held_concurrency_permit.take());
                    let mut shutdown_rx = self.shutdown_rx.clone();
                    if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                        return Err(RunnerError::Remote(format!(
                            "server shutting down while waiting for Pool B slot for run '{run_id}'"
                        )));
                    }
                    let now = Instant::now();
                    let effective_deadline = deadlines.resolve_effective(
                        now,
                        wait_start,
                        wait_timeout,
                        soonest_active,
                        self.active_wait_hard_cap,
                    );
                    let Some(rem) = effective_deadline
                        .checked_duration_since(now)
                        .filter(|d| !d.is_zero())
                    else {
                        return Err(RunnerError::Remote(format!(
                            "timed out waiting {}ms for Pool B slot for run '{run_id}'",
                            wait_timeout.as_millis()
                        )));
                    };
                    tokio::select! {
                        biased;
                        () = crate::engine::wait_for_shutdown(&mut shutdown_rx) => {
                            return Err(RunnerError::Remote(format!(
                                "server shutting down while waiting for Pool B slot for run '{run_id}'"
                            )));
                        }
                        () = tokio::time::sleep(rem) => {}
                        () = &mut lease_notified => {
                            let cur_epoch = lease
                                .state
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .progress_epoch;
                            if cur_epoch > observed_progress_epoch {
                                observed_progress_epoch = cur_epoch;
                                deadlines.on_progress(Instant::now(), wait_timeout);
                            }
                        }
                        () = &mut global_notified, if listen_global => {}
                    }
                }
            }
        };
        drop(waiter_ticket);

        // Guard against mid-RPC future cancellation so a cancelled step never leaves a dirty
        // claim pinned inside `lease.state.active` while preserving live sibling steps on a
        // shared multi-slot claim until the last active sibling finishes.
        struct ActiveClaimRpcGuard {
            lease: Arc<RunSandboxLease>,
            active: Arc<ActiveRunClaim>,
            cleanup_tasks: ClaimCleanupTaskList,
            shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
            armed: bool,
        }
        impl Drop for ActiveClaimRpcGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let shutdown = self.shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow());
                let evicted = {
                    let mut inner = self.lease.state.lock().unwrap_or_else(|p| p.into_inner());
                    self.active
                        .draining_for_yield
                        .store(true, Ordering::Release);
                    self.active.evict_when_idle.store(true, Ordering::Release);
                    let in_flight = self.active.in_flight_steps.load(Ordering::Acquire);
                    if in_flight <= 1 || inner.released || shutdown {
                        inner
                            .active
                            .iter()
                            .position(|cur| Arc::ptr_eq(cur, &self.active))
                            .map(|pos| inner.active.swap_remove(pos))
                    } else {
                        None
                    }
                };
                if let Some(evicted) = evicted {
                    if let Some(ref sem) = evicted.dispatch_slots {
                        sem.close();
                    }
                    self.lease.notify.notify_waiters();
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let task = handle.spawn(cleanup_active_claim_arc(evicted));
                        register_cleanup_task(&self.cleanup_tasks, task);
                    }
                } else {
                    self.lease.notify.notify_waiters();
                }
            }
        }
        let mut rpc_cancel_guard = ActiveClaimRpcGuard {
            lease: Arc::clone(&lease),
            active: Arc::clone(&active),
            cleanup_tasks: Arc::clone(&self.cleanup_tasks),
            shutdown_rx: self.shutdown_rx.clone(),
            armed: true,
        };

        // Release `lease.state` before dispatching the RPC so parallel steps in the same wave
        // execute concurrently up to the worker's advertised `max_slots` (and up to
        // `--k8s-max-claims-per-run` claims) without starting per-step RPC deadlines while queued.
        ctx.notify_claimed(sumex_runner::StepClaimInfo {
            runner_backend: self.backend_name().to_string(),
            worker_id: Some(active.sandbox_name.clone()),
            vm_boot_ms,
            queue_wait_ms: wait_start
                .elapsed()
                .saturating_sub(gate_wait_elapsed)
                .as_millis() as u64,
        });
        let exec_res = self
            .execute_rpc_on_client(
                active.client.clone(),
                RemoteStepRpcArgs {
                    sandbox_name: &active.sandbox_name,
                    workspace_root,
                    step,
                    ctx,
                    files,
                    ws_token,
                    vm_boot_ms,
                    execute_timeout,
                },
            )
            .await;
        drop(_active_long_guard);
        rpc_cancel_guard.armed = false;
        drop(rpc_cancel_guard);
        if let Err(ref rpc_err) = exec_res {
            let evicted = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                active.draining_for_yield.store(true, Ordering::Release);
                active.evict_when_idle.store(true, Ordering::Release);
                let in_flight = active.in_flight_steps.load(Ordering::Acquire);
                if rpc_err.fatal_pod_loss || in_flight <= 1 || inner.released {
                    inner
                        .active
                        .iter()
                        .position(|cur| Arc::ptr_eq(cur, &active))
                        .map(|pos| inner.active.swap_remove(pos))
                } else {
                    None
                }
            };
            if let Some(evicted) = evicted {
                if let Some(ref sem) = evicted.dispatch_slots {
                    sem.close();
                }
                slot_guard.suppress_notify();
                drop(slot_guard);
                drop(held_concurrency_permit);
                drop(active);
                cleanup_active_claim_arc(evicted).await;
                lease.notify.notify_waiters();
            } else {
                drop(slot_guard);
                drop(held_concurrency_permit);
                drop(active);
            }
        } else {
            let yielded = {
                let mut inner = lease.state.lock().unwrap_or_else(|p| p.into_inner());
                let waiters = self.claim_waiters.load(Ordering::Acquire);
                let in_flight = active.in_flight_steps.load(Ordering::Acquire);
                if (active.evict_when_idle.load(Ordering::Acquire) && in_flight <= 1)
                    || should_yield_surplus_claim(
                        inner.active.len(),
                        in_flight,
                        waiters,
                        inner.waiter_queue.is_empty(),
                    )
                {
                    inner
                        .active
                        .iter()
                        .position(|cur| Arc::ptr_eq(cur, &active))
                        .map(|pos| inner.active.swap_remove(pos))
                } else {
                    update_surplus_claim_drain_state(&inner.active, &active, in_flight, waiters);
                    None
                }
            };
            if let Some(evicted) = yielded {
                if let Some(ref sem) = evicted.dispatch_slots {
                    sem.close();
                }
                slot_guard.suppress_notify();
                drop(slot_guard);
                drop(held_concurrency_permit);
                drop(active);
                cleanup_active_claim_arc(evicted).await;
                lease.notify.notify_waiters();
            } else {
                drop(slot_guard);
                drop(held_concurrency_permit);
            }
        }
        exec_res.map_err(|e| e.err)
    }
}
