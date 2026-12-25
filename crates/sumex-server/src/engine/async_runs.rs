// SPDX-License-Identifier: Apache-2.0

use super::proto_conv::{policy_to_pb, run_result_to_completed_event};
use super::types::{PatchSubmission, RUN_EVENT_CHANNEL_CAPACITY, RunResult, RunStepResult};
use super::{SumexEngine, pb};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use sumex_core::StoredRun;
use sumex_core::cas::unix_now_ms;
use sumex_distill::{DistilledDiagnostics, EvalVerdict};
use sumex_policy::{PolicyDecision, PolicyEvaluation, RiskLevel};
use tokio::sync::{Mutex, Notify, broadcast, mpsc};
use tracing::warn;
use ulid::Ulid;

pub(crate) const MAX_ASYNC_RUN_HISTORY: usize = 1024;
pub const DEFAULT_MAX_ACTIVE_ASYNC_RUNS: usize = 64;

/// Metadata returned immediately when an asynchronous patch run is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsyncRunAccepted {
    pub run_id: String,
    pub accepted_at_unix_ms: u64,
}

/// Failure modes returned by `SumexEngine::submit_patch_async`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncSubmitError {
    ShuttingDown,
    Overloaded(String),
    Execution(String),
}

/// Owned snapshot of an in-flight async run served to gRPC status queries.
#[derive(Debug, Clone)]
pub struct AsyncRunSnapshot {
    pub state: String,
    pub policy: Option<PolicyEvaluation>,
    pub steps: Vec<RunStepResult>,
    pub diagnostics: Vec<DistilledDiagnostics>,
    pub eval_verdicts: Vec<EvalVerdict>,
    pub provenance_cas_hash: String,
    pub provenance_bundle_cas_hash: Option<String>,
    pub patch_to_feedback_ms: u64,
}

pub(crate) struct AsyncRunState {
    pub(crate) state: String,
    pub(crate) policy: Option<PolicyEvaluation>,
    pub(crate) steps: Vec<RunStepResult>,
    pub(crate) diagnostics: Vec<DistilledDiagnostics>,
    pub(crate) eval_verdicts: Vec<EvalVerdict>,
    pub(crate) provenance_cas_hash: String,
    pub(crate) provenance_bundle_cas_hash: Option<String>,
    pub(crate) patch_to_feedback_ms: u64,
    pub(crate) history: VecDeque<pb::RunEvent>,
    pub(crate) tx: broadcast::Sender<pb::RunEvent>,
}

impl AsyncRunState {
    pub(crate) fn push_history(&mut self, ev: pb::RunEvent) {
        if self.history.len() >= MAX_ASYNC_RUN_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(ev);
    }
}

pub(crate) struct AsyncRunManager {
    pub(crate) runs: std::sync::RwLock<HashMap<String, Arc<Mutex<AsyncRunState>>>>,
    pub(crate) active_async_runs: Arc<AtomicUsize>,
    pub(crate) drain_notify: Arc<Notify>,
}

impl Default for AsyncRunManager {
    fn default() -> Self {
        Self {
            runs: std::sync::RwLock::new(HashMap::new()),
            active_async_runs: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
        }
    }
}

pub(crate) struct AsyncRunGuard {
    pub(crate) manager: Arc<AsyncRunManager>,
    pub(crate) engine: Arc<SumexEngine>,
    pub(crate) run_id: String,
}

impl Drop for AsyncRunGuard {
    fn drop(&mut self) {
        self.manager
            .runs
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.run_id);
        self.engine.unregister_events(&self.run_id);
        self.engine.unregister_cancellation(&self.run_id);
        if self
            .manager
            .active_async_runs
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            self.manager.drain_notify.notify_waiters();
        }
    }
}

pub(crate) struct ActiveAsyncSlotReservation {
    active_async_runs: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
    armed: bool,
}

impl ActiveAsyncSlotReservation {
    pub(crate) fn try_acquire(
        active_async_runs: &Arc<AtomicUsize>,
        drain_notify: &Arc<Notify>,
        max_active: usize,
    ) -> Option<Self> {
        let mut cur = active_async_runs.load(Ordering::Acquire);
        loop {
            if cur >= max_active {
                return None;
            }
            match active_async_runs.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active_async_runs: Arc::clone(active_async_runs),
                        drain_notify: Arc::clone(drain_notify),
                        armed: true,
                    });
                }
                Err(next) => cur = next,
            }
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ActiveAsyncSlotReservation {
    fn drop(&mut self) {
        if self.armed && self.active_async_runs.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drain_notify.notify_waiters();
        }
    }
}

pub(crate) fn default_queued_policy() -> PolicyEvaluation {
    PolicyEvaluation {
        risk_level: RiskLevel::Low,
        decision: PolicyDecision::Allow,
        violations: vec![],
        blast_radius_score: 0.0,
        blast_radius_contributors: vec![],
    }
}

impl SumexEngine {
    /// Accepts a patch submission for non-blocking background execution, registering both
    /// live event broadcast and cooperative cancellation channels before returning `QUEUED`.
    pub async fn submit_patch_async(
        self: &Arc<Self>,
        sub: PatchSubmission,
        max_active: usize,
    ) -> Result<AsyncRunAccepted, AsyncSubmitError> {
        if self.is_shutting_down() {
            return Err(AsyncSubmitError::ShuttingDown);
        }
        let mut slot_reservation = ActiveAsyncSlotReservation::try_acquire(
            &self.async_runs.active_async_runs,
            &self.async_runs.drain_notify,
            max_active.max(1),
        )
        .ok_or_else(|| {
            AsyncSubmitError::Overloaded(format!(
                "too many concurrent async submit_patch runs (limit={})",
                max_active.max(1)
            ))
        })?;

        let accepted_at_unix_ms = unix_now_ms();
        let run_id = format!("run_{}", Ulid::generate());
        let queued_policy = default_queued_policy();
        let queued_row = StoredRun {
            run_id: run_id.clone(),
            repo_id: sub.repo_id.clone(),
            base_commit: sub.base_commit.clone(),
            virtual_tree_hash: String::new(),
            state: "QUEUED".to_string(),
            patch_to_feedback_ms: 0,
            policy_json: serde_json::to_string(&queued_policy)
                .map_err(|e| AsyncSubmitError::Execution(self.redact_str(&e.to_string())))?,
            steps_json: "[]".to_string(),
            diagnostics_json: "[]".to_string(),
            provenance_cas_hash: String::new(),
            actor_json: serde_json::to_string(&sub.actor).unwrap_or_default(),
            actor_id: sub.actor.identity.clone(),
            actor_kind: sub.actor.kind.clone(),
            model_name: sub.actor.model_name.clone(),
            session_id: sub.actor.session_id.clone(),
            eval_verdicts_json: "[]".to_string(),
            ..Default::default()
        };
        self.cas
            .upsert_run(&queued_row)
            .await
            .map_err(|e| AsyncSubmitError::Execution(self.redact_str(&e.to_string())))?;

        let (tx, _) = broadcast::channel(128);
        let entry = Arc::new(Mutex::new(AsyncRunState {
            state: "QUEUED".to_string(),
            policy: None,
            steps: vec![],
            diagnostics: vec![],
            eval_verdicts: vec![],
            provenance_cas_hash: String::new(),
            provenance_bundle_cas_hash: None,
            patch_to_feedback_ms: 0,
            history: VecDeque::new(),
            tx,
        }));
        self.async_runs
            .runs
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(run_id.clone(), Arc::clone(&entry));
        // Register live broadcast and cancellation channels before returning QUEUED so
        // immediate subscribers and cancel_run callers never miss or race the run.
        let _ = self.register_events(&run_id);
        let _ = self.register_cancellation(&run_id);

        slot_reservation.disarm();
        let async_guard = AsyncRunGuard {
            manager: Arc::clone(&self.async_runs),
            engine: Arc::clone(self),
            run_id: run_id.clone(),
        };
        let engine = Arc::clone(self);
        let run_id_bg = run_id.clone();
        let repo_id_bg = sub.repo_id.clone();
        let base_commit_bg = sub.base_commit.clone();
        let actor_bg = sub.actor.clone();

        tokio::spawn(async move {
            let _async_guard = async_guard;
            {
                let mut guard = entry.lock().await;
                guard.state = "RUNNING".to_string();
            }
            let mut running_row = queued_row;
            running_row.state = "RUNNING".to_string();
            if let Err(e) = engine.cas.upsert_run(&running_row).await {
                let redacted = engine.redact_str(&e.to_string());
                warn!(run_id = %run_id_bg, error = %redacted, "failed persisting RUNNING state for async submit_patch");
            }

            let (obs_tx, mut obs_rx) = mpsc::channel::<pb::RunEvent>(RUN_EVENT_CHANNEL_CAPACITY);
            let exec_fut =
                engine.execute_patch_with_events_and_id(sub, Some(obs_tx), Some(run_id_bg.clone()));
            let forward_fut = async {
                while let Some(mut ev) = obs_rx.recv().await {
                    ev.run_id = run_id_bg.clone();
                    match &ev.payload {
                        Some(pb::run_event::Payload::RunCompleted(_)) => {
                            continue;
                        }
                        Some(pb::run_event::Payload::DiagnosticsReady(d)) => {
                            let diag =
                                serde_json::from_str::<DistilledDiagnostics>(&d.distilled_json)
                                    .ok();
                            let mut guard = entry.lock().await;
                            if let Some(parsed) = diag {
                                guard.diagnostics.push(parsed);
                            }
                            guard.push_history(ev.clone());
                            let _ = guard.tx.send(ev);
                        }
                        _ => {
                            let mut guard = entry.lock().await;
                            guard.push_history(ev.clone());
                            let _ = guard.tx.send(ev);
                        }
                    }
                }
            };

            let (exec_res, ()) = tokio::join!(exec_fut, forward_fut);
            match exec_res {
                Ok(res) => {
                    record_async_completion(&entry, res).await;
                }
                Err(err) => {
                    let redacted_err = engine.redact_str(&err.to_string());
                    warn!(run_id = %run_id_bg, error = %redacted_err, "async submit_patch execution failed");
                    let elapsed_ms = unix_now_ms().saturating_sub(accepted_at_unix_ms);
                    let fail_policy = default_queued_policy();
                    let needs_failed_row = match engine.cas.get_run(&run_id_bg).await {
                        Ok(None) => true,
                        Ok(Some(StoredRun { state, .. })) => {
                            matches!(state.as_str(), "QUEUED" | "RUNNING")
                        }
                        Err(_) => false,
                    };
                    if needs_failed_row {
                        let stored = StoredRun {
                            run_id: run_id_bg.clone(),
                            repo_id: repo_id_bg,
                            base_commit: base_commit_bg,
                            virtual_tree_hash: String::new(),
                            state: "FAILED".to_string(),
                            patch_to_feedback_ms: elapsed_ms,
                            policy_json: serde_json::to_string(&fail_policy)
                                .unwrap_or_else(|_| "{}".to_string()),
                            steps_json: "[]".to_string(),
                            diagnostics_json: "[]".to_string(),
                            provenance_cas_hash: String::new(),
                            actor_json: serde_json::to_string(&actor_bg).unwrap_or_default(),
                            actor_id: actor_bg.identity.clone(),
                            actor_kind: actor_bg.kind.clone(),
                            model_name: actor_bg.model_name.clone(),
                            session_id: actor_bg.session_id.clone(),
                            eval_verdicts_json: "[]".to_string(),
                            ..Default::default()
                        };
                        let _ = engine.cas.upsert_run(&stored).await;
                        engine.invalidate_metrics_finops_cache().await;
                    }
                    let ev = pb::RunEvent {
                        run_id: run_id_bg.clone(),
                        timestamp_unix_ms: unix_now_ms(),
                        payload: Some(pb::run_event::Payload::RunCompleted(
                            pb::RunCompletedEvent {
                                final_state: pb::RunState::Failed as i32,
                                patch_to_feedback_ms: elapsed_ms,
                                steps: vec![],
                                policy: Some(policy_to_pb(&fail_policy)),
                                provenance_cas_hash: String::new(),
                                provenance_bundle_cas_hash: String::new(),
                                eval_verdicts: vec![],
                            },
                        )),
                    };
                    let mut guard = entry.lock().await;
                    guard.state = "FAILED".to_string();
                    guard.policy = Some(fail_policy);
                    guard.patch_to_feedback_ms = elapsed_ms;
                    guard.push_history(ev.clone());
                    let _ = guard.tx.send(ev);
                }
            }
        });

        Ok(AsyncRunAccepted {
            run_id,
            accepted_at_unix_ms,
        })
    }

    /// Waits up to `timeout` for all accepted async `submit_patch` runs to finish.
    pub async fn drain_async_runs(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.async_runs.drain_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.async_runs.active_async_runs.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }

    /// Returns a point-in-time snapshot of an active async run, if present.
    pub async fn get_async_run_snapshot(&self, run_id: &str) -> Option<AsyncRunSnapshot> {
        let entry = self
            .async_runs
            .runs
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(run_id)
            .cloned()?;
        let guard = entry.lock().await;
        Some(AsyncRunSnapshot {
            state: guard.state.clone(),
            policy: guard.policy.clone(),
            steps: guard.steps.clone(),
            diagnostics: guard.diagnostics.clone(),
            eval_verdicts: guard.eval_verdicts.clone(),
            provenance_cas_hash: guard.provenance_cas_hash.clone(),
            provenance_bundle_cas_hash: guard.provenance_bundle_cas_hash.clone(),
            patch_to_feedback_ms: guard.patch_to_feedback_ms,
        })
    }

    /// Returns buffered history and a live broadcast receiver for an active async run.
    pub async fn subscribe_async_run(
        &self,
        run_id: &str,
    ) -> Option<(Vec<pb::RunEvent>, broadcast::Receiver<pb::RunEvent>)> {
        let entry = self
            .async_runs
            .runs
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(run_id)
            .cloned()?;
        let guard = entry.lock().await;
        Some((
            guard.history.iter().cloned().collect(),
            guard.tx.subscribe(),
        ))
    }
}

async fn record_async_completion(entry: &Arc<Mutex<AsyncRunState>>, res: RunResult) {
    let ev = run_result_to_completed_event(&res);
    let mut guard = entry.lock().await;
    guard.state = res.state;
    guard.policy = Some(res.policy);
    guard.steps = res.steps;
    guard.diagnostics = res.diagnostics;
    guard.eval_verdicts = res.eval_verdicts;
    guard.provenance_cas_hash = res.provenance_cas_hash;
    guard.provenance_bundle_cas_hash = res.provenance_bundle_cas_hash;
    guard.patch_to_feedback_ms = res.patch_to_feedback_ms;
    guard.push_history(ev.clone());
    let _ = guard.tx.send(ev);
}
