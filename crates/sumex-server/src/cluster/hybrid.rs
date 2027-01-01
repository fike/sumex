// SPDX-License-Identifier: Apache-2.0

use super::registry::WorkerRegistry;
use async_trait::async_trait;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};
use sumex_core::{IsolationTier, Stage, StepSpec};
use sumex_runner::{RunnerError, SandboxRunner, StepDispatchContext, StepExecutionOutput};
use tokio::sync::Notify;

pub(super) fn step_requires_ephemeral_vm(step: &StepSpec, require_ephemeral_vm: bool) -> bool {
    require_ephemeral_vm || step.isolation == IsolationTier::EphemeralVm
}

pub(super) fn step_uses_release_ephemeral_pool(step: &StepSpec, ctx: &StepDispatchContext) -> bool {
    ctx.authoritative_release
        && !ctx.require_ephemeral_vm
        && step.stage == Stage::Release
        && step.isolation != IsolationTier::Warm
}

pub(super) fn step_prefers_ephemeral_vm(
    step: &StepSpec,
    risk_level: &str,
    require_ephemeral_vm: bool,
    allow_warm_trunk_routing: bool,
) -> bool {
    if step_requires_ephemeral_vm(step, require_ephemeral_vm) {
        return true;
    }
    if risk_level.eq_ignore_ascii_case("HIGH") {
        if allow_warm_trunk_routing && step.isolation == IsolationTier::Warm {
            return false;
        }
        return true;
    }
    match step.isolation {
        IsolationTier::EphemeralVm => true,
        IsolationTier::Warm => false,
        IsolationTier::Auto => step.stage == Stage::Release,
    }
}

async fn delegate_with_gate_fallback(
    target: &Arc<dyn SandboxRunner>,
    workspace_root: &Path,
    step: &StepSpec,
    ctx: &StepDispatchContext,
) -> Result<StepExecutionOutput, RunnerError> {
    if !target.supports_deferred_concurrency_gate()
        && let Some(ref gate) = ctx.concurrency_gate
    {
        let _permit = gate.acquire().await?;
        let mut cleared = ctx.clone();
        cleared.concurrency_gate = None;
        return target
            .execute_step_with_context(workspace_root, step, &cleared)
            .await;
    }
    target
        .execute_step_with_context(workspace_root, step, ctx)
        .await
}

/// Multi-tier router combining Pool A (warm workers), air-gapped Pool B (ephemeral Kata/gVisor pods),
/// and an optional dedicated release Pool B for authoritative `Stage::Release` steps.
pub struct TieredClusterRunner {
    pub warm_pool: Arc<dyn SandboxRunner>,
    pub ephemeral_pool: Option<Arc<dyn SandboxRunner>>,
    pub release_ephemeral_pool: Option<Arc<dyn SandboxRunner>>,
}

impl TieredClusterRunner {
    pub fn new(
        warm_pool: Arc<dyn SandboxRunner>,
        ephemeral_pool: Option<Arc<dyn SandboxRunner>>,
    ) -> Self {
        Self {
            warm_pool,
            ephemeral_pool,
            release_ephemeral_pool: None,
        }
    }

    pub fn with_release_ephemeral_pool(
        mut self,
        release_ephemeral_pool: Option<Arc<dyn SandboxRunner>>,
    ) -> Self {
        self.release_ephemeral_pool = release_ephemeral_pool;
        self
    }

    pub fn select_tier(&self, step: &StepSpec, risk_level: &str) -> &Arc<dyn SandboxRunner> {
        if step_prefers_ephemeral_vm(step, risk_level, false, false)
            && let Some(ref eph) = self.ephemeral_pool
        {
            return eph;
        }
        &self.warm_pool
    }

    pub fn select_tier_checked(
        &self,
        step: &StepSpec,
        risk_level: &str,
        require_ephemeral_vm: bool,
    ) -> Result<&Arc<dyn SandboxRunner>, RunnerError> {
        self.select_tier_checked_with_trunk(step, risk_level, require_ephemeral_vm, false)
    }

    pub fn select_tier_checked_with_trunk(
        &self,
        step: &StepSpec,
        risk_level: &str,
        require_ephemeral_vm: bool,
        allow_warm_trunk_routing: bool,
    ) -> Result<&Arc<dyn SandboxRunner>, RunnerError> {
        if step_requires_ephemeral_vm(step, require_ephemeral_vm) {
            return self.ephemeral_pool.as_ref().ok_or_else(|| {
                RunnerError::Remote(format!(
                    "ephemeral Pool B sandbox required for step '{}' (isolation={:?}, untrusted={require_ephemeral_vm}) but no Pool B runner is configured",
                    step.id, step.isolation
                ))
            });
        }
        if step_prefers_ephemeral_vm(step, risk_level, false, allow_warm_trunk_routing)
            && let Some(ref eph) = self.ephemeral_pool
        {
            return Ok(eph);
        }
        Ok(&self.warm_pool)
    }
}

#[async_trait]
impl SandboxRunner for TieredClusterRunner {
    fn backend_name(&self) -> &'static str {
        if self.ephemeral_pool.is_some() {
            "tiered_cluster_multi_pool"
        } else {
            self.warm_pool.backend_name()
        }
    }

    fn supports_deferred_concurrency_gate(&self) -> bool {
        true
    }

    fn isolates_workspace(&self) -> bool {
        self.warm_pool.isolates_workspace()
            && self
                .ephemeral_pool
                .as_ref()
                .is_none_or(|p| p.isolates_workspace())
            && self
                .release_ephemeral_pool
                .as_ref()
                .is_none_or(|p| p.isolates_workspace())
    }

    async fn execute_step(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
    ) -> Result<StepExecutionOutput, RunnerError> {
        self.execute_step_with_context(workspace_root, step, &StepDispatchContext::default())
            .await
    }

    async fn execute_step_with_context(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
        ctx: &StepDispatchContext,
    ) -> Result<StepExecutionOutput, RunnerError> {
        if step_uses_release_ephemeral_pool(step, ctx)
            && let Some(ref rel) = self.release_ephemeral_pool
        {
            return delegate_with_gate_fallback(rel, workspace_root, step, ctx).await;
        }
        let target = self.select_tier_checked_with_trunk(
            step,
            &ctx.risk_level,
            ctx.require_ephemeral_vm,
            ctx.allow_warm_trunk_routing,
        )?;
        delegate_with_gate_fallback(target, workspace_root, step, ctx).await
    }
}

/// Dual Pool B router used by `--runner k8s-sandbox` when a dedicated release `SandboxWarmPool`
/// is configured alongside the default air-gapped untrusted pool.
pub struct K8sDualSandboxPoolRunner {
    pub default_pool: Arc<dyn SandboxRunner>,
    pub release_pool: Arc<dyn SandboxRunner>,
}

impl K8sDualSandboxPoolRunner {
    pub fn new(default_pool: Arc<dyn SandboxRunner>, release_pool: Arc<dyn SandboxRunner>) -> Self {
        Self {
            default_pool,
            release_pool,
        }
    }
}

#[async_trait]
impl SandboxRunner for K8sDualSandboxPoolRunner {
    fn backend_name(&self) -> &'static str {
        self.default_pool.backend_name()
    }

    fn supports_deferred_concurrency_gate(&self) -> bool {
        true
    }

    fn isolates_workspace(&self) -> bool {
        self.default_pool.isolates_workspace() && self.release_pool.isolates_workspace()
    }

    async fn execute_step(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
    ) -> Result<StepExecutionOutput, RunnerError> {
        self.execute_step_with_context(workspace_root, step, &StepDispatchContext::default())
            .await
    }

    async fn execute_step_with_context(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
        ctx: &StepDispatchContext,
    ) -> Result<StepExecutionOutput, RunnerError> {
        let target = if step_uses_release_ephemeral_pool(step, ctx) {
            &self.release_pool
        } else {
            &self.default_pool
        };
        delegate_with_gate_fallback(target, workspace_root, step, ctx).await
    }
}

/// Configuration for `HybridSpilloverRunner` (`--runner hybrid`).
#[derive(Debug, Clone)]
pub struct HybridSpilloverConfig {
    pub local_slots: usize,
    pub local_vcpus: u32,
    pub pool: String,
    pub queue_for_autoscaler: bool,
}

pub(super) struct LocalSchedulerState {
    pub(super) used_slots: usize,
    pub(super) used_vcpus: u32,
    pub(super) max_slots: usize,
    pub(super) max_vcpus: u32,
    pub(super) wait_queue: VecDeque<u64>,
    pub(super) next_ticket: u64,
}

pub(super) struct LocalScheduler {
    pub(super) state: Mutex<LocalSchedulerState>,
    pub(super) notify: Notify,
}

impl LocalScheduler {
    pub(super) fn new(max_slots: usize, max_vcpus: u32) -> Self {
        Self {
            state: Mutex::new(LocalSchedulerState {
                used_slots: 0,
                used_vcpus: 0,
                max_slots: max_slots.max(1),
                max_vcpus: max_vcpus.max(1),
                wait_queue: VecDeque::new(),
                next_ticket: 1,
            }),
            notify: Notify::new(),
        }
    }

    fn try_acquire_inner(
        self: &Arc<Self>,
        req_vcpus: u32,
        respect_wait_queue: bool,
    ) -> Option<LocalPermitGuard> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if respect_wait_queue && !st.wait_queue.is_empty() {
            return None;
        }
        if st.used_slots < st.max_slots && st.used_vcpus.saturating_add(req_vcpus) <= st.max_vcpus {
            st.used_slots += 1;
            st.used_vcpus = st.used_vcpus.saturating_add(req_vcpus);
            return Some(LocalPermitGuard {
                scheduler: self.clone(),
                vcpus: req_vcpus,
            });
        }
        None
    }

    pub(super) fn try_acquire_fast(self: &Arc<Self>, req_vcpus: u32) -> Option<LocalPermitGuard> {
        self.try_acquire_inner(req_vcpus, true)
    }

    pub(super) fn try_acquire_immediate(
        self: &Arc<Self>,
        req_vcpus: u32,
    ) -> Option<LocalPermitGuard> {
        self.try_acquire_inner(req_vcpus, false)
    }

    pub(super) async fn acquire_queued(self: &Arc<Self>, req_vcpus: u32) -> LocalPermitGuard {
        let waiter = LocalWaiterGuard::enter(self);
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let acquired = {
                let mut st = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if st.wait_queue.front() == Some(&waiter.ticket_id)
                    && st.used_slots < st.max_slots
                    && st.used_vcpus.saturating_add(req_vcpus) <= st.max_vcpus
                {
                    st.wait_queue.pop_front();
                    st.used_slots += 1;
                    st.used_vcpus = st.used_vcpus.saturating_add(req_vcpus);
                    let more_waiters = !st.wait_queue.is_empty();
                    drop(st);
                    if more_waiters {
                        self.notify.notify_waiters();
                    }
                    true
                } else {
                    false
                }
            };
            if acquired {
                drop(waiter);
                return LocalPermitGuard {
                    scheduler: self.clone(),
                    vcpus: req_vcpus,
                };
            }
            notified.await;
        }
    }
}

pub(super) struct LocalWaiterGuard<'a> {
    pub(super) scheduler: &'a LocalScheduler,
    pub(super) ticket_id: u64,
}

impl<'a> LocalWaiterGuard<'a> {
    pub(super) fn enter(scheduler: &'a LocalScheduler) -> Self {
        let mut st = scheduler
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let ticket_id = st.next_ticket;
        st.next_ticket = st.next_ticket.saturating_add(1);
        st.wait_queue.push_back(ticket_id);
        Self {
            scheduler,
            ticket_id,
        }
    }
}

impl Drop for LocalWaiterGuard<'_> {
    fn drop(&mut self) {
        let removed = {
            let mut st = self
                .scheduler
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(pos) = st.wait_queue.iter().position(|id| *id == self.ticket_id) {
                st.wait_queue.remove(pos);
                true
            } else {
                false
            }
        };
        if removed {
            self.scheduler.notify.notify_waiters();
        }
    }
}

pub(super) struct LocalPermitGuard {
    pub(super) scheduler: Arc<LocalScheduler>,
    pub(super) vcpus: u32,
}

impl Drop for LocalPermitGuard {
    fn drop(&mut self) {
        {
            let mut st = self
                .scheduler
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            st.used_slots = st.used_slots.saturating_sub(1);
            st.used_vcpus = st.used_vcpus.saturating_sub(self.vcpus);
        }
        self.scheduler.notify.notify_waiters();
    }
}

/// Three-tier hybrid runner combining Tier-0 local execution with remote Pool A spillover
/// and Zero-Trust Pool B ephemeral Kata isolation.
pub struct HybridSpilloverRunner {
    pub local_runner: Arc<dyn SandboxRunner>,
    pub remote_pool_a: Arc<dyn SandboxRunner>,
    pub ephemeral_pool_b: Option<Arc<dyn SandboxRunner>>,
    pub release_ephemeral_pool: Option<Arc<dyn SandboxRunner>>,
    pub registry: Arc<WorkerRegistry>,
    pub pool: String,
    pub(super) local_scheduler: Arc<LocalScheduler>,
    pub(super) local_vcpu_capacity: u32,
    pub queue_for_autoscaler: bool,
}

impl HybridSpilloverRunner {
    pub fn new(
        local_runner: Arc<dyn SandboxRunner>,
        remote_pool_a: Arc<dyn SandboxRunner>,
        ephemeral_pool_b: Option<Arc<dyn SandboxRunner>>,
        registry: Arc<WorkerRegistry>,
        cfg: HybridSpilloverConfig,
    ) -> Self {
        let slots = cfg.local_slots.max(1);
        let vcpus = cfg.local_vcpus.max(1);
        Self {
            local_runner,
            remote_pool_a,
            ephemeral_pool_b,
            release_ephemeral_pool: None,
            registry,
            pool: cfg.pool,
            local_scheduler: Arc::new(LocalScheduler::new(slots, vcpus)),
            local_vcpu_capacity: vcpus,
            queue_for_autoscaler: cfg.queue_for_autoscaler,
        }
    }

    pub fn with_release_ephemeral_pool(
        mut self,
        release_ephemeral_pool: Option<Arc<dyn SandboxRunner>>,
    ) -> Self {
        self.release_ephemeral_pool = release_ephemeral_pool;
        self
    }

    pub(super) fn has_remote_capacity_path(&self) -> bool {
        self.queue_for_autoscaler || self.registry.active_worker_count(&self.pool) > 0
    }

    pub(super) async fn run_local_with_permit(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
        ctx: &StepDispatchContext,
        initial_permit: LocalPermitGuard,
    ) -> Result<StepExecutionOutput, RunnerError> {
        let Some(ref gate) = ctx.concurrency_gate else {
            return self
                .run_local_exec_inner(workspace_root, step, ctx, initial_permit)
                .await;
        };
        let req_vcpus = u32::from(step.resources.vcpus)
            .max(1)
            .min(self.local_vcpu_capacity);
        let mut current_local = Some(initial_permit);
        let mut held_concurrency_permit: Option<sumex_runner::ConcurrencyPermitGuard> = None;
        let local_permit = loop {
            let lp = match current_local.take() {
                Some(p) => p,
                None => match held_concurrency_permit.take() {
                    Some(cp) => match self.local_scheduler.try_acquire_immediate(req_vcpus) {
                        Some(p) => {
                            held_concurrency_permit = Some(cp);
                            break p;
                        }
                        None => {
                            // Local capacity became busy while waiting on the concurrency
                            // group; release the concurrency permit before re-waiting.
                            drop(cp);
                            self.local_scheduler.acquire_queued(req_vcpus).await
                        }
                    },
                    None => self.local_scheduler.acquire_queued(req_vcpus).await,
                },
            };
            match gate.try_acquire()? {
                Some(cp) => {
                    held_concurrency_permit = Some(cp);
                    break lp;
                }
                None => {
                    drop(lp);
                    held_concurrency_permit = Some(gate.acquire().await?);
                }
            }
        };
        let mut delegated_ctx = ctx.clone();
        delegated_ctx.concurrency_gate = None;
        let res = self
            .run_local_exec_inner(workspace_root, step, &delegated_ctx, local_permit)
            .await;
        drop(held_concurrency_permit);
        res
    }

    async fn run_local_exec_inner(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
        ctx: &StepDispatchContext,
        permit: LocalPermitGuard,
    ) -> Result<StepExecutionOutput, RunnerError> {
        let res = if self.local_runner.backend_name() == "local_isolated"
            && self.has_remote_capacity_path()
        {
            let ws_buf = workspace_root.to_path_buf();
            let overlay = tokio::task::spawn_blocking(move || {
                sumex_runner::OverlayMount::mount_or_copy(&ws_buf)
            })
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))??;
            let out = match self
                .local_runner
                .execute_step_with_context(&overlay.merged_dir, step, ctx)
                .await
            {
                Ok(out) => out,
                Err(err) => {
                    let _ = overlay.unmount_async().await;
                    drop(permit);
                    return Err(err);
                }
            };
            let ws_root = workspace_root.to_path_buf();
            let outputs = step.outputs.clone();
            let exit_code = out.exit_code;
            tokio::task::spawn_blocking(move || -> Result<(), RunnerError> {
                let mut overlay = overlay;
                let collected = if exit_code == 0 && !outputs.is_empty() {
                    sumex_core::patch::collect_declared_output_files(&overlay.merged_dir, &outputs)?
                } else {
                    Vec::new()
                };
                let _ = overlay.unmount();
                if !collected.is_empty() {
                    sumex_core::patch::write_declared_outputs(&ws_root, &collected)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))??;
            Ok(out)
        } else {
            self.local_runner
                .execute_step_with_context(workspace_root, step, ctx)
                .await
        };
        drop(permit);
        res
    }
}

#[async_trait]
impl SandboxRunner for HybridSpilloverRunner {
    fn backend_name(&self) -> &'static str {
        "hybrid_local_spillover"
    }

    fn supports_deferred_concurrency_gate(&self) -> bool {
        true
    }

    fn isolates_workspace(&self) -> bool {
        self.local_runner.isolates_workspace()
            && self.remote_pool_a.isolates_workspace()
            && self
                .ephemeral_pool_b
                .as_ref()
                .is_none_or(|p| p.isolates_workspace())
            && self
                .release_ephemeral_pool
                .as_ref()
                .is_none_or(|p| p.isolates_workspace())
    }

    async fn execute_step(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
    ) -> Result<StepExecutionOutput, RunnerError> {
        self.execute_step_with_context(workspace_root, step, &StepDispatchContext::default())
            .await
    }

    async fn execute_step_with_context(
        &self,
        workspace_root: &Path,
        step: &StepSpec,
        ctx: &StepDispatchContext,
    ) -> Result<StepExecutionOutput, RunnerError> {
        if step_uses_release_ephemeral_pool(step, ctx)
            && let Some(ref rel) = self.release_ephemeral_pool
        {
            return delegate_with_gate_fallback(rel, workspace_root, step, ctx).await;
        }
        if step_requires_ephemeral_vm(step, ctx.require_ephemeral_vm) {
            let eph = self.ephemeral_pool_b.as_ref().ok_or_else(|| {
                RunnerError::Remote(format!(
                    "ephemeral Pool B sandbox required for step '{}' (isolation={:?}, untrusted={}) but no Pool B runner is configured",
                    step.id, step.isolation, ctx.require_ephemeral_vm
                ))
            })?;
            return delegate_with_gate_fallback(eph, workspace_root, step, ctx).await;
        }
        if step_prefers_ephemeral_vm(step, &ctx.risk_level, false, ctx.allow_warm_trunk_routing) {
            if let Some(ref eph) = self.ephemeral_pool_b {
                return delegate_with_gate_fallback(eph, workspace_root, step, ctx).await;
            }
            if self.has_remote_capacity_path() {
                return delegate_with_gate_fallback(&self.remote_pool_a, workspace_root, step, ctx)
                    .await;
            }
        }

        let req_vcpus = u32::from(step.resources.vcpus)
            .max(1)
            .min(self.local_vcpu_capacity);

        if let Some(permit) = self.local_scheduler.try_acquire_fast(req_vcpus) {
            return self
                .run_local_with_permit(workspace_root, step, ctx, permit)
                .await;
        }

        if self.has_remote_capacity_path() {
            return delegate_with_gate_fallback(&self.remote_pool_a, workspace_root, step, ctx)
                .await;
        }

        let permit = self.local_scheduler.acquire_queued(req_vcpus).await;
        self.run_local_with_permit(workspace_root, step, ctx, permit)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn wave_c2_hybrid_runners_isolates_workspace_composition() {
        let local: Arc<dyn SandboxRunner> = Arc::new(sumex_runner::LocalIsolatedRunner);
        let overlay: Arc<dyn SandboxRunner> = Arc::new(sumex_runner::OverlayIsolatedRunner);
        let env_local: Arc<dyn SandboxRunner> = Arc::new(
            sumex_runner::LocalIsolatedRunner::with_extra_env(BTreeMap::new()),
        );

        assert!(TieredClusterRunner::new(Arc::clone(&overlay), None).isolates_workspace());
        assert!(
            TieredClusterRunner::new(Arc::clone(&overlay), Some(Arc::clone(&overlay)))
                .isolates_workspace()
        );
        assert!(!TieredClusterRunner::new(Arc::clone(&local), None).isolates_workspace());
        assert!(
            !TieredClusterRunner::new(Arc::clone(&overlay), Some(Arc::clone(&local)))
                .isolates_workspace()
        );
        assert!(
            !TieredClusterRunner::new(Arc::clone(&env_local), Some(Arc::clone(&overlay)))
                .isolates_workspace()
        );

        let dir = tempfile::tempdir().unwrap();
        let cas = sumex_core::CasStore::open(dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let cfg = HybridSpilloverConfig {
            pool: "pool_a".into(),
            local_slots: 1,
            local_vcpus: 1,
            queue_for_autoscaler: false,
        };
        assert!(
            HybridSpilloverRunner::new(
                Arc::clone(&overlay),
                Arc::clone(&overlay),
                None,
                Arc::clone(&registry),
                cfg.clone(),
            )
            .isolates_workspace()
        );
        assert!(
            HybridSpilloverRunner::new(
                Arc::clone(&overlay),
                Arc::clone(&overlay),
                Some(Arc::clone(&overlay)),
                Arc::clone(&registry),
                cfg.clone(),
            )
            .isolates_workspace()
        );
        assert!(
            !HybridSpilloverRunner::new(
                Arc::clone(&local),
                Arc::clone(&overlay),
                Some(Arc::clone(&overlay)),
                Arc::clone(&registry),
                cfg.clone(),
            )
            .isolates_workspace()
        );
        assert!(
            !HybridSpilloverRunner::new(
                Arc::clone(&overlay),
                Arc::clone(&local),
                Some(Arc::clone(&overlay)),
                Arc::clone(&registry),
                cfg.clone(),
            )
            .isolates_workspace()
        );
        assert!(
            !HybridSpilloverRunner::new(
                Arc::clone(&overlay),
                Arc::clone(&overlay),
                Some(Arc::clone(&local)),
                Arc::clone(&registry),
                cfg,
            )
            .isolates_workspace()
        );
    }

    struct StubLocalRunner {
        exit_code: i32,
        write_file: &'static str,
    }

    #[async_trait]
    impl SandboxRunner for StubLocalRunner {
        fn backend_name(&self) -> &'static str {
            "local_isolated"
        }

        fn isolates_workspace(&self) -> bool {
            false
        }

        async fn execute_step(
            &self,
            workspace_root: &Path,
            step: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            self.execute_step_with_context(workspace_root, step, &StepDispatchContext::default())
                .await
        }

        async fn execute_step_with_context(
            &self,
            workspace_root: &Path,
            _step: &StepSpec,
            _ctx: &StepDispatchContext,
        ) -> Result<StepExecutionOutput, RunnerError> {
            std::fs::write(workspace_root.join(self.write_file), "produced")?;
            Ok(StepExecutionOutput {
                exit_code: self.exit_code,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_ms: 1,
                vm_boot_ms: 0,
                runner_backend: "local_isolated".into(),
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

    #[tokio::test]
    async fn issue_306_hybrid_run_local_syncs_outputs_only_when_exit_zero_and_declared() {
        let cas_dir = tempfile::tempdir().unwrap();
        let cas = sumex_core::CasStore::open(cas_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let overlay: Arc<dyn SandboxRunner> = Arc::new(sumex_runner::OverlayIsolatedRunner);
        let cfg = HybridSpilloverConfig {
            pool: "pool_a".into(),
            local_slots: 1,
            local_vcpus: 1,
            queue_for_autoscaler: true,
        };
        let make_step = |outputs: Vec<String>| StepSpec {
            id: "s".into(),
            name: None,
            depends_on: vec![],
            stage: Stage::PrePr,
            command: vec![],
            commands: vec![],
            workdir: String::new(),
            inputs: vec![],
            interface_inputs: vec![],
            outputs,
            env: BTreeMap::new(),
            env_allowlist: vec![],
            cache_policy: sumex_core::CachePolicy::ReadWrite,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            isolation: IsolationTier::Warm,
            flakiness: sumex_core::FlakinessConfig::default(),
            distiller: sumex_core::DistillerKind::Auto,
            concurrency_group: None,
            concurrency: None,
            priority: sumex_core::StepPriority::Normal,
            services: vec![],
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            schedule: None,
        };

        // Non-zero exit with declared outputs must NOT copy output to workspace_root.
        let ws_fail = tempfile::tempdir().unwrap();
        let runner_fail = HybridSpilloverRunner::new(
            Arc::new(StubLocalRunner {
                exit_code: 1,
                write_file: "out.txt",
            }),
            Arc::clone(&overlay),
            None,
            Arc::clone(&registry),
            cfg.clone(),
        );
        let permit = runner_fail.local_scheduler.try_acquire_fast(1).unwrap();
        let out = runner_fail
            .run_local_with_permit(
                ws_fail.path(),
                &make_step(vec!["out.txt".into()]),
                &StepDispatchContext::default(),
                permit,
            )
            .await
            .unwrap();
        assert_eq!(out.exit_code, 1);
        assert!(!ws_fail.path().join("out.txt").exists());

        // Zero exit with empty outputs must NOT copy output to workspace_root.
        let ws_empty = tempfile::tempdir().unwrap();
        let runner_ok = HybridSpilloverRunner::new(
            Arc::new(StubLocalRunner {
                exit_code: 0,
                write_file: "out.txt",
            }),
            Arc::clone(&overlay),
            None,
            Arc::clone(&registry),
            cfg,
        );
        let permit = runner_ok.local_scheduler.try_acquire_fast(1).unwrap();
        let out = runner_ok
            .run_local_with_permit(
                ws_empty.path(),
                &make_step(vec![]),
                &StepDispatchContext::default(),
                permit,
            )
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(!ws_empty.path().join("out.txt").exists());

        // Zero exit with declared outputs MUST copy output to workspace_root.
        let ws_ok = tempfile::tempdir().unwrap();
        let permit = runner_ok.local_scheduler.try_acquire_fast(1).unwrap();
        let out = runner_ok
            .run_local_with_permit(
                ws_ok.path(),
                &make_step(vec!["out.txt".into()]),
                &StepDispatchContext::default(),
                permit,
            )
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            std::fs::read_to_string(ws_ok.path().join("out.txt")).unwrap(),
            "produced"
        );
    }

    struct TagStubRunner {
        tag: &'static str,
    }

    #[async_trait]
    impl SandboxRunner for TagStubRunner {
        fn backend_name(&self) -> &'static str {
            self.tag
        }
        fn isolates_workspace(&self) -> bool {
            true
        }
        async fn execute_step(
            &self,
            _workspace_root: &Path,
            _step: &StepSpec,
        ) -> Result<StepExecutionOutput, RunnerError> {
            Ok(StepExecutionOutput {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                duration_ms: 0,
                vm_boot_ms: 0,
                runner_backend: self.tag.into(),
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

    #[tokio::test]
    async fn issue_482_release_pool_routing_across_tiered_hybrid_and_dual_k8s_runners() {
        let ws = tempfile::tempdir().unwrap();
        let warm: Arc<dyn SandboxRunner> = Arc::new(TagStubRunner { tag: "warm" });
        let airgap: Arc<dyn SandboxRunner> = Arc::new(TagStubRunner { tag: "airgap" });
        let release: Arc<dyn SandboxRunner> = Arc::new(TagStubRunner { tag: "release" });

        let tiered = TieredClusterRunner::new(Arc::clone(&warm), Some(Arc::clone(&airgap)))
            .with_release_ephemeral_pool(Some(Arc::clone(&release)));
        let dual_k8s = K8sDualSandboxPoolRunner::new(Arc::clone(&airgap), Arc::clone(&release));
        let cas_dir = tempfile::tempdir().unwrap();
        let cas = sumex_core::CasStore::open(cas_dir.path()).await.unwrap();
        let registry = Arc::new(WorkerRegistry::new(cas, 30_000));
        let hybrid = HybridSpilloverRunner::new(
            Arc::clone(&warm),
            Arc::clone(&warm),
            Some(Arc::clone(&airgap)),
            registry,
            HybridSpilloverConfig {
                pool: "warm".into(),
                local_slots: 1,
                local_vcpus: 1,
                queue_for_autoscaler: false,
            },
        )
        .with_release_ephemeral_pool(Some(Arc::clone(&release)));

        let mk_step = |stage: Stage, iso: IsolationTier| StepSpec {
            id: "s".into(),
            name: None,
            depends_on: vec![],
            stage,
            command: vec![],
            commands: vec![],
            workdir: String::new(),
            inputs: vec![],
            interface_inputs: vec![],
            outputs: vec![],
            env: BTreeMap::new(),
            env_allowlist: vec![],
            cache_policy: sumex_core::CachePolicy::Disabled,
            ast_early_cutoff: sumex_core::AstEarlyCutoffConfig::default(),
            resources: sumex_core::ResourceLimits::default(),
            isolation: iso,
            flakiness: sumex_core::FlakinessConfig::default(),
            distiller: sumex_core::DistillerKind::Auto,
            concurrency_group: None,
            concurrency: None,
            priority: sumex_core::StepPriority::Normal,
            services: vec![],
            cancel_on_wave_failure: false,
            blocking: true,
            on_demand: false,
            schedule: None,
        };

        let auth_rel = StepDispatchContext {
            authoritative_release: true,
            ..Default::default()
        };
        let non_auth = StepDispatchContext::default();
        let untrusted_rel = StepDispatchContext {
            authoritative_release: true,
            require_ephemeral_vm: true,
            ..Default::default()
        };

        for iso in [IsolationTier::Auto, IsolationTier::EphemeralVm] {
            let s = mk_step(Stage::Release, iso);
            assert_eq!(
                tiered
                    .execute_step_with_context(ws.path(), &s, &auth_rel)
                    .await
                    .unwrap()
                    .runner_backend,
                "release"
            );
            assert_eq!(
                dual_k8s
                    .execute_step_with_context(ws.path(), &s, &auth_rel)
                    .await
                    .unwrap()
                    .runner_backend,
                "release"
            );
            assert_eq!(
                hybrid
                    .execute_step_with_context(ws.path(), &s, &auth_rel)
                    .await
                    .unwrap()
                    .runner_backend,
                "release"
            );
            // Non-authoritative Release stays air-gapped.
            assert_eq!(
                tiered
                    .execute_step_with_context(ws.path(), &s, &non_auth)
                    .await
                    .unwrap()
                    .runner_backend,
                "airgap"
            );
            assert_eq!(
                dual_k8s
                    .execute_step_with_context(ws.path(), &s, &non_auth)
                    .await
                    .unwrap()
                    .runner_backend,
                "airgap"
            );
            // Untrusted Release stays air-gapped.
            assert_eq!(
                tiered
                    .execute_step_with_context(ws.path(), &s, &untrusted_rel)
                    .await
                    .unwrap()
                    .runner_backend,
                "airgap"
            );
            assert_eq!(
                hybrid
                    .execute_step_with_context(ws.path(), &s, &untrusted_rel)
                    .await
                    .unwrap()
                    .runner_backend,
                "airgap"
            );
        }

        // Warm Release / PrePr / PostMerge never route to release pool.
        let warm_rel = mk_step(Stage::Release, IsolationTier::Warm);
        assert_eq!(
            tiered
                .execute_step_with_context(ws.path(), &warm_rel, &auth_rel)
                .await
                .unwrap()
                .runner_backend,
            "warm"
        );
        let pre_pr = mk_step(Stage::PrePr, IsolationTier::Auto);
        assert_eq!(
            dual_k8s
                .execute_step_with_context(ws.path(), &pre_pr, &auth_rel)
                .await
                .unwrap()
                .runner_backend,
            "airgap"
        );
        let post_merge = mk_step(Stage::PostMerge, IsolationTier::EphemeralVm);
        assert_eq!(
            hybrid
                .execute_step_with_context(ws.path(), &post_merge, &auth_rel)
                .await
                .unwrap()
                .runner_backend,
            "airgap"
        );

        assert_eq!(dual_k8s.backend_name(), "airgap");
        assert!(dual_k8s.supports_deferred_concurrency_gate());
        assert!(dual_k8s.isolates_workspace());

        // isolates_workspace respects release pool too.
        let local_non_iso: Arc<dyn SandboxRunner> = Arc::new(sumex_runner::LocalIsolatedRunner);
        assert!(
            !TieredClusterRunner::new(Arc::clone(&warm), Some(Arc::clone(&airgap)))
                .with_release_ephemeral_pool(Some(Arc::clone(&local_non_iso)))
                .isolates_workspace()
        );
        assert!(
            !K8sDualSandboxPoolRunner::new(Arc::clone(&airgap), local_non_iso).isolates_workspace()
        );
    }
}
