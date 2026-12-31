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
    pub(crate) engine_active_run: Option<super::EngineActiveRunGuard>,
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
        drop(self.engine_active_run.take());
    }
}

pub(crate) struct ActiveAsyncSlotReservation {
    active_async_runs: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
    armed: bool,
    engine_active_run: Option<super::EngineActiveRunGuard>,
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
                        engine_active_run: None,
                    });
                }
                Err(next) => cur = next,
            }
        }
    }

    pub(crate) fn attach_engine_run(&mut self, guard: super::EngineActiveRunGuard) {
        self.engine_active_run = Some(guard);
    }

    pub(crate) fn take_engine_run(&mut self) -> Option<super::EngineActiveRunGuard> {
        self.engine_active_run.take()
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

fn build_async_stored_run(
    run_id: &str,
    repo_id: &str,
    base_commit: &str,
    state: &str,
    patch_to_feedback_ms: u64,
    policy_json: String,
    actor: &sumex_policy::AuditActor,
) -> StoredRun {
    StoredRun {
        run_id: run_id.to_string(),
        repo_id: repo_id.to_string(),
        base_commit: base_commit.to_string(),
        state: state.to_string(),
        patch_to_feedback_ms,
        policy_json,
        steps_json: "[]".to_string(),
        diagnostics_json: "[]".to_string(),
        actor_json: serde_json::to_string(actor).unwrap_or_default(),
        actor_id: actor.identity.clone(),
        actor_kind: actor.kind.clone(),
        model_name: actor.model_name.clone(),
        session_id: actor.session_id.clone(),
        eval_verdicts_json: "[]".to_string(),
        ..Default::default()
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
        slot_reservation.attach_engine_run(self.enter_active_run());

        let accepted_at_unix_ms = unix_now_ms();
        let run_id = format!("run_{}", Ulid::generate());
        let queued_policy = default_queued_policy();
        let queued_row = build_async_stored_run(
            &run_id,
            &sub.repo_id,
            &sub.base_commit,
            "QUEUED",
            0,
            serde_json::to_string(&queued_policy)
                .map_err(|e| AsyncSubmitError::Execution(self.redact_str(&e.to_string())))?,
            &sub.actor,
        );
        struct QueuedRowCleanupGuard {
            cas: sumex_core::CasStore,
            run_id: String,
            repo_id: String,
            base_commit: String,
            actor: sumex_policy::AuditActor,
            accepted_at_unix_ms: u64,
            armed: bool,
        }
        impl Drop for QueuedRowCleanupGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let Ok(handle) = tokio::runtime::Handle::try_current() else {
                    return;
                };
                let cas = self.cas.clone();
                let run_id = self.run_id.clone();
                let repo_id = self.repo_id.clone();
                let base_commit = self.base_commit.clone();
                let actor = self.actor.clone();
                let elapsed_ms = unix_now_ms().saturating_sub(self.accepted_at_unix_ms);
                handle.spawn(async move {
                    let stored = build_async_stored_run(
                        &run_id,
                        &repo_id,
                        &base_commit,
                        "CANCELLED",
                        elapsed_ms,
                        serde_json::to_string(&default_queued_policy())
                            .unwrap_or_else(|_| "{}".to_string()),
                        &actor,
                    );
                    let _ = cas.upsert_terminal_run_if_active(&stored).await;
                });
            }
        }

        let mut queued_cleanup_guard = QueuedRowCleanupGuard {
            cas: self.cas.clone(),
            run_id: run_id.clone(),
            repo_id: sub.repo_id.clone(),
            base_commit: sub.base_commit.clone(),
            actor: sub.actor.clone(),
            accepted_at_unix_ms,
            armed: true,
        };
        self.cas
            .upsert_run(&queued_row)
            .await
            .map_err(|e| AsyncSubmitError::Execution(self.redact_str(&e.to_string())))?;
        if self.is_shutting_down() {
            return Err(AsyncSubmitError::ShuttingDown);
        }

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
            engine_active_run: slot_reservation.take_engine_run(),
        };
        let engine = Arc::clone(self);
        let run_id_bg = run_id.clone();
        let repo_id_bg = sub.repo_id.clone();
        let base_commit_bg = sub.base_commit.clone();
        let actor_bg = sub.actor.clone();

        tokio::spawn(async move {
            let _async_guard = async_guard;
            let engine_work = Arc::clone(&engine);
            let entry_work = Arc::clone(&entry);
            let run_id_work = run_id_bg.clone();
            let worker = tokio::spawn(async move {
                {
                    let mut guard = entry_work.lock().await;
                    guard.state = "RUNNING".to_string();
                }
                if let Err(e) = engine_work
                    .cas
                    .mark_run_running_if_queued(&run_id_work)
                    .await
                {
                    let redacted = engine_work.redact_str(&e.to_string());
                    warn!(run_id = %run_id_work, error = %redacted, "failed persisting RUNNING state for async submit_patch");
                }

                let (obs_tx, mut obs_rx) =
                    mpsc::channel::<pb::RunEvent>(RUN_EVENT_CHANNEL_CAPACITY);
                let exec_fut = engine_work.execute_patch_with_events_and_id(
                    sub,
                    Some(obs_tx),
                    Some(run_id_work.clone()),
                );
                let forward_fut = async {
                    while let Some(ev) = obs_rx.recv().await {
                        forward_async_obs_event(&entry_work, ev, &run_id_work).await;
                    }
                };

                let (exec_res, ()) = tokio::join!(exec_fut, forward_fut);
                exec_res
            });

            match worker.await {
                Ok(Ok(res)) => {
                    record_async_completion(&entry, res).await;
                }
                Ok(Err(err)) => {
                    let is_cancelled = super::queue::is_run_cancelled_error(&err);
                    let terminal_state = if is_cancelled { "CANCELLED" } else { "FAILED" };
                    let terminal_pb_state = if is_cancelled {
                        pb::RunState::Cancelled as i32
                    } else {
                        pb::RunState::Failed as i32
                    };
                    let redacted_err = engine.redact_str(&err.to_string());
                    if is_cancelled {
                        warn!(run_id = %run_id_bg, error = %redacted_err, "async submit_patch cancelled");
                    } else {
                        warn!(run_id = %run_id_bg, error = %redacted_err, "async submit_patch execution failed");
                    }
                    let elapsed_ms = unix_now_ms().saturating_sub(accepted_at_unix_ms);
                    let fail_policy = default_queued_policy();
                    let stored = build_async_stored_run(
                        &run_id_bg,
                        &repo_id_bg,
                        &base_commit_bg,
                        terminal_state,
                        elapsed_ms,
                        serde_json::to_string(&fail_policy).unwrap_or_else(|_| "{}".to_string()),
                        &actor_bg,
                    );
                    if engine
                        .cas
                        .upsert_terminal_run_if_active(&stored)
                        .await
                        .unwrap_or(false)
                    {
                        engine.invalidate_metrics_finops_cache().await;
                    }
                    let ev = pb::RunEvent {
                        run_id: run_id_bg.clone(),
                        timestamp_unix_ms: unix_now_ms(),
                        payload: Some(pb::run_event::Payload::RunCompleted(
                            pb::RunCompletedEvent {
                                final_state: terminal_pb_state,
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
                    guard.state = terminal_state.to_string();
                    guard.policy = Some(fail_policy);
                    guard.patch_to_feedback_ms = elapsed_ms;
                    guard.push_history(ev.clone());
                    let _ = guard.tx.send(ev);
                }
                Err(join_err) => {
                    let redacted_err = engine.redact_str(&join_err.to_string());
                    warn!(run_id = %run_id_bg, error = %redacted_err, "async submit_patch worker task panicked or aborted");
                    let elapsed_ms = unix_now_ms().saturating_sub(accepted_at_unix_ms);
                    let fail_policy = default_queued_policy();
                    let stored = build_async_stored_run(
                        &run_id_bg,
                        &repo_id_bg,
                        &base_commit_bg,
                        "FAILED",
                        elapsed_ms,
                        serde_json::to_string(&fail_policy).unwrap_or_else(|_| "{}".to_string()),
                        &actor_bg,
                    );
                    if engine
                        .cas
                        .upsert_terminal_run_if_active(&stored)
                        .await
                        .unwrap_or(false)
                    {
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
        queued_cleanup_guard.armed = false;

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

async fn forward_async_obs_event(
    entry: &Arc<Mutex<AsyncRunState>>,
    mut ev: pb::RunEvent,
    run_id: &str,
) {
    ev.run_id = run_id.to_string();
    match &ev.payload {
        Some(pb::run_event::Payload::RunCompleted(_)) => {}
        Some(pb::run_event::Payload::DiagnosticsReady(d)) => {
            let diag = serde_json::from_str::<DistilledDiagnostics>(&d.distilled_json).ok();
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

#[cfg(test)]
mod tests {
    use super::*;
    use sumex_core::{CasStore, FileDelta, FileDeltaOp, Stage};
    use sumex_policy::{AuditActor, AuditLog, SecretVault};
    use sumex_runner::LocalIsolatedRunner;

    #[tokio::test]
    async fn issue_301_build_stored_run_and_record_completion_preserve_all_fields() {
        let actor = AuditActor {
            kind: "AGENT".into(),
            identity: "bot-301".into(),
            model_name: Some("model-x".into()),
            model_version: None,
            session_id: Some("sess-1".into()),
            origin_ref: None,
        };
        let row = build_async_stored_run(
            "run_a",
            "org/repo",
            "abc123",
            "QUEUED",
            77,
            "{\"risk_level\":\"LOW\"}".into(),
            &actor,
        );
        assert_eq!(row.run_id, "run_a");
        assert_eq!(row.repo_id, "org/repo");
        assert_eq!(row.base_commit, "abc123");
        assert_eq!(row.state, "QUEUED");
        assert_eq!(row.patch_to_feedback_ms, 77);
        assert_eq!(row.policy_json, "{\"risk_level\":\"LOW\"}");
        assert_eq!(row.steps_json, "[]");
        assert_eq!(row.diagnostics_json, "[]");
        assert_eq!(row.actor_id, "bot-301");
        assert_eq!(row.actor_kind, "AGENT");
        assert_eq!(row.model_name.as_deref(), Some("model-x"));
        assert_eq!(row.session_id.as_deref(), Some("sess-1"));
        assert!(row.actor_json.contains("bot-301"));
        assert_eq!(row.eval_verdicts_json, "[]");

        let (tx, mut rx) = broadcast::channel(8);
        let entry = Arc::new(Mutex::new(AsyncRunState {
            state: "RUNNING".into(),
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
        let res = RunResult {
            run_id: "run_a".into(),
            repo_id: "org/repo".into(),
            base_commit: "abc123".into(),
            virtual_tree_hash: "sha256:t".into(),
            state: "PASSED".into(),
            patch_to_feedback_ms: 19,
            policy: default_queued_policy(),
            steps: vec![RunStepResult {
                step_id: "ok".into(),
                state: "PASSED".into(),
                cache_hit: "NONE".into(),
                duration_ms: 5,
                exit_code: 0,
                flaky_detected: false,
                raw_log_cas_hash: "sha256:l".into(),
                runner_backend: "local".into(),
                vm_boot_ms: 0,
                worker_id: None,
                l1_cache_hits: 0,
                blobs_fetched: 0,
                output_digests: vec![],
                advisory: false,
                queue_wait_ms: 0,
            }],
            diagnostics: vec![],
            eval_verdicts: vec![],
            provenance_cas_hash: "sha256:p".into(),
            provenance_bundle_cas_hash: Some("sha256:b".into()),
        };
        record_async_completion(&entry, res).await;
        {
            let guard = entry.lock().await;
            assert_eq!(guard.state, "PASSED");
            assert!(guard.policy.is_some());
            assert_eq!(guard.steps.len(), 1);
            assert_eq!(guard.provenance_cas_hash, "sha256:p");
            assert_eq!(
                guard.provenance_bundle_cas_hash.as_deref(),
                Some("sha256:b")
            );
            assert_eq!(guard.patch_to_feedback_ms, 19);
            assert_eq!(guard.history.len(), 1);
        }
        let ev = rx.recv().await.unwrap();
        assert!(matches!(
            ev.payload,
            Some(pb::run_event::Payload::RunCompleted(_))
        ));

        // Verify submit_patch_async forwards exactly ONE RunCompleted event (ignoring obs_rx's copy).
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas,
            Arc::new(LocalIsolatedRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "single-completed",
  steps: [step("wait", { command: ["sleep", "0.08"] })]
});"#;
        let accepted = engine
            .submit_patch_async(
                PatchSubmission {
                    repo_id: "mem".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![FileDelta {
                        path: ".sumex/pipeline.ts".into(),
                        op: FileDeltaOp::Upsert,
                        content: pipeline.as_bytes().to_vec(),
                        mode: None,
                    }],
                    actor,
                    target_steps: vec![],
                    stages: vec![Stage::PrePr],
                    speculative_queue: false,
                    preapplied_diff: false,
                },
                4,
            )
            .await
            .unwrap();
        let (history, mut sub_rx) = engine.subscribe_async_run(&accepted.run_id).await.unwrap();
        let mut completed_count = history
            .iter()
            .filter(|e| matches!(e.payload, Some(pb::run_event::Payload::RunCompleted(_))))
            .count();
        while let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_secs(3), sub_rx.recv()).await {
            if matches!(ev.payload, Some(pb::run_event::Payload::RunCompleted(_))) {
                completed_count += 1;
            }
        }
        assert!(engine.drain_async_runs(Duration::from_secs(3)).await);
        assert_eq!(completed_count, 1);
    }

    #[tokio::test]
    async fn issue_301_forward_async_obs_event_captures_diagnostics_and_skips_completed() {
        let (tx, mut rx) = broadcast::channel(8);
        let entry = Arc::new(Mutex::new(AsyncRunState {
            state: "RUNNING".into(),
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

        forward_async_obs_event(
            &entry,
            pb::RunEvent {
                run_id: "old".into(),
                timestamp_unix_ms: 1,
                payload: Some(pb::run_event::Payload::RunCompleted(
                    pb::RunCompletedEvent::default(),
                )),
            },
            "run_diag",
        )
        .await;
        assert!(entry.lock().await.history.is_empty());

        let diag = DistilledDiagnostics {
            schema_version: "1".into(),
            run_id: "run_diag".into(),
            step_id: "test".into(),
            flakiness: sumex_distill::FlakinessReport {
                verified_deterministic: true,
                reexecutions: 0,
                flaky_detected: false,
            },
            compression: sumex_distill::CompressionStats {
                raw_bytes: 100,
                distilled_bytes: 20,
                compression_ratio: 0.8,
                estimated_tokens_saved: 20,
            },
            raw_log_cas_hash: "sha256:raw".into(),
            diagnostics: vec![],
            truncated_count: 0,
            workdir: None,
        };
        let diag_json = serde_json::to_string(&diag).unwrap();
        forward_async_obs_event(
            &entry,
            pb::RunEvent {
                run_id: "old".into(),
                timestamp_unix_ms: 2,
                payload: Some(pb::run_event::Payload::DiagnosticsReady(
                    pb::DiagnosticsReadyEvent {
                        step_id: "test".into(),
                        distilled_json: diag_json,
                        compression_ratio: 0.8,
                    },
                )),
            },
            "run_diag",
        )
        .await;
        {
            let guard = entry.lock().await;
            assert_eq!(guard.diagnostics.len(), 1);
            assert_eq!(guard.diagnostics[0].step_id, "test");
            assert_eq!(guard.history.len(), 1);
            assert_eq!(guard.history[0].run_id, "run_diag");
        }
        let received = rx.recv().await.unwrap();
        assert_eq!(received.run_id, "run_diag");
        assert!(matches!(
            received.payload,
            Some(pb::run_event::Payload::DiagnosticsReady(_))
        ));

        forward_async_obs_event(
            &entry,
            pb::RunEvent {
                run_id: "old".into(),
                timestamp_unix_ms: 3,
                payload: Some(pb::run_event::Payload::StepStarted(pb::StepStartedEvent {
                    step_id: "test".into(),
                    runner_backend: "local".into(),
                    vm_boot_ms: 0,
                    worker_id: String::new(),
                    queue_wait_ms: 0,
                })),
            },
            "run_diag",
        )
        .await;
        assert_eq!(entry.lock().await.history.len(), 2);
        let received2 = rx.recv().await.unwrap();
        assert_eq!(received2.run_id, "run_diag");
        assert!(matches!(
            received2.payload,
            Some(pb::run_event::Payload::StepStarted(_))
        ));
    }

    #[tokio::test]
    async fn issue_362_shutdown_cancels_async_run_and_persists_cancelled_state() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let engine = Arc::new(
            SumexEngine::new(
                cas.clone(),
                Arc::new(LocalIsolatedRunner),
                None,
                None,
                audit,
                None,
                SecretVault::new(),
            )
            .with_shutdown(shut_rx),
        );
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "shutdown-cancel",
  steps: [step("slow", { cache_policy: "disabled", command: ["sleep", "10"] })]
});"#;
        let sub = PatchSubmission {
            repo_id: "acme/shut".into(),
            base_commit: "HEAD".into(),
            unified_diff: String::new(),
            extra_files: vec![FileDelta {
                path: ".sumex/pipeline.ts".into(),
                op: FileDeltaOp::Upsert,
                content: pipeline.as_bytes().to_vec(),
                mode: None,
            }],
            actor: AuditActor {
                kind: "AGENT".into(),
                identity: "bot-362".into(),
                model_name: None,
                model_version: None,
                session_id: None,
                origin_ref: None,
            },
            target_steps: vec![],
            stages: vec![Stage::PrePr],
            speculative_queue: false,
            preapplied_diff: false,
        };
        let accepted = engine
            .submit_patch_async(sub.clone(), DEFAULT_MAX_ACTIVE_ASYNC_RUNS)
            .await
            .unwrap();
        let (_hist, mut rx) = engine.subscribe_async_run(&accepted.run_id).await.unwrap();
        // Wait until the slow step starts executing.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(ev) = rx.recv().await
                    && matches!(ev.payload, Some(pb::run_event::Payload::StepStarted(_)))
                {
                    break;
                }
            }
        })
        .await
        .expect("async run must start slow step");
        assert!(engine.is_run_active(&accepted.run_id).await);

        shut_tx.send(true).unwrap();
        assert!(engine.drain_async_runs(Duration::from_secs(5)).await);

        let stored = cas.get_run(&accepted.run_id).await.unwrap().unwrap();
        assert_eq!(stored.state, "CANCELLED");
        assert!(!engine.is_run_active(&accepted.run_id).await);
        assert!(!engine.is_run_active("nonexistent").await);

        let completed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if let Some(pb::run_event::Payload::RunCompleted(c)) = ev.payload {
                            return c;
                        }
                    }
                    Err(e) => panic!("expected RunCompleted(Cancelled), got {e:?}"),
                }
            }
        })
        .await
        .expect("subscriber must receive RunCompleted");
        assert_eq!(completed.final_state, pb::RunState::Cancelled as i32);

        // Direct execute_patch_with_options after shutdown returns RunCancelledError.
        let direct_err = engine
            .execute_patch_with_options(sub, Default::default(), None)
            .await
            .unwrap_err();
        assert!(
            super::super::queue::is_run_cancelled_error(&direct_err),
            "expected RunCancelledError after shutdown, got {direct_err:#}"
        );
    }

    #[tokio::test]
    async fn issue_406_async_run_supervision_persists_failed_on_worker_panic() {
        struct PanicRunner;
        #[async_trait::async_trait]
        impl sumex_runner::SandboxRunner for PanicRunner {
            fn backend_name(&self) -> &'static str {
                "panic"
            }

            async fn execute_step(
                &self,
                _ws: &std::path::Path,
                _step: &sumex_core::StepSpec,
            ) -> Result<sumex_runner::StepExecutionOutput, sumex_runner::RunnerError> {
                panic!("simulated worker task panic");
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path().join("cas")).await.unwrap();
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let engine = Arc::new(SumexEngine::new(
            cas.clone(),
            Arc::new(PanicRunner),
            None,
            None,
            audit,
            None,
            SecretVault::new(),
        ));
        let pipeline = r#"import { definePipeline, step } from "@sumex/sdk";
export default definePipeline({
  name: "panic-test",
  steps: [step("boom", { command: ["true"] })]
});"#;
        let accepted = engine
            .submit_patch_async(
                PatchSubmission {
                    repo_id: "mem".into(),
                    base_commit: "HEAD".into(),
                    unified_diff: String::new(),
                    extra_files: vec![FileDelta {
                        path: ".sumex/pipeline.ts".into(),
                        op: FileDeltaOp::Upsert,
                        content: pipeline.as_bytes().to_vec(),
                        mode: None,
                    }],
                    actor: AuditActor {
                        kind: "HUMAN".into(),
                        identity: "u1".into(),
                        model_name: None,
                        model_version: None,
                        session_id: None,
                        origin_ref: None,
                    },
                    target_steps: vec![],
                    stages: vec![Stage::PrePr],
                    speculative_queue: false,
                    preapplied_diff: false,
                },
                4,
            )
            .await
            .unwrap();
        let (history, mut rx) = engine.subscribe_async_run(&accepted.run_id).await.unwrap();
        assert!(engine.drain_async_runs(Duration::from_secs(5)).await);
        let stored = cas.get_run(&accepted.run_id).await.unwrap().unwrap();
        assert_eq!(stored.state, "FAILED");
        assert!(!engine.is_run_active(&accepted.run_id).await);
        let mut final_state = history.into_iter().find_map(|ev| match ev.payload {
            Some(pb::run_event::Payload::RunCompleted(c)) => Some(c.final_state),
            _ => None,
        });
        if final_state.is_none() {
            final_state = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match rx.recv().await {
                        Ok(ev) => {
                            if let Some(pb::run_event::Payload::RunCompleted(c)) = ev.payload {
                                return c.final_state;
                            }
                        }
                        Err(e) => panic!("expected RunCompleted(Failed), got {e:?}"),
                    }
                }
            })
            .await
            .ok();
        }
        assert_eq!(final_state, Some(pb::RunState::Failed as i32));
    }
}
