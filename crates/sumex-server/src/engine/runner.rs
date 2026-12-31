// SPDX-License-Identifier: Apache-2.0

use super::dag_scheduler::DagReadyQueue;
use super::merge_queue_exec::{
    AutoMergeMode, MergeCommitRequest, MergeEntryMeta, MergeExecutionStatus, PolicyStackLayer,
    PromotedLayer, evaluate_combined_stack_policy, promoted_layer_from_meta,
};
use super::pipeline_io::{
    collect_and_store_outputs, collect_and_store_outputs_with_bytes, eval_should_run,
    is_single_normal_component, normalize_rel_path_for_check, overwrite_trusted_pipeline_ts,
    read_confined_pipeline_ts, redact_bytes_dual, redact_diagnostics_with, redact_str_dual,
    restore_cached_outputs,
};
use super::proto_conv::{policy_to_pb, run_result_to_completed_event, step_to_pb};
use super::queue::{
    ConcurrencyScheduler, QueueFullError, RunCancelledError, StepQueueRequest,
    is_run_cancelled_error,
};
use super::session_cache::{MAX_SESSION_ATTEMPTS_CACHE, SESSION_ATTEMPTS_TTL_MS};
use super::types::{
    PatchSubmission, RunResult, RunStepResult, ServerOverloadedError, TrustedExecutionOptions,
    emit_run_event, resolve_action_platform, wait_for_shutdown,
};
use super::{SumexEngine, pb};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use sumex_core::cas::unix_now_ms;
use sumex_core::{
    ActionCacheEntry, CachePolicy, PatchError, QueueItemStatus, QueuedPatch, StackPatch, Stage,
    StoredRun, VirtualWorkspace,
};
use sumex_distill::{DistillRequest, DistilledDiagnostics, EvalVerdict, distill_output};
use sumex_policy::{
    AuditActor, AuditRecord, PolicyDecision, PolicyEvaluation, PolicyFileDelta, PolicyFileOp,
    SlsaArtifactDigest, SlsaPolicySummary, SlsaProvenanceInput, build_slsa_provenance,
    build_slsa_provenance_checked, is_immutable_git_commit,
};
use sumex_runner::{SandboxRunner, StepDispatchContext};
use tokio::sync::{broadcast, mpsc};
use tracing::{info, warn};
use ulid::Ulid;

enum EngineGateOutcome {
    WaveCancelled,
    Cancelled(String),
    QueueFull { group: String, max_depth: usize },
}

struct EngineConcurrencyGate {
    step_queue: Arc<super::queue::StepConcurrencyQueue>,
    run_id: String,
    repo_id: String,
    pr_key: String,
    step_id: String,
    group: String,
    pipeline_limit: Option<u32>,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    wave_fail_rx: Option<tokio::sync::watch::Receiver<bool>>,
    tx: broadcast::Sender<pb::RunEvent>,
    observer: Option<mpsc::Sender<pb::RunEvent>>,
    metrics: Arc<crate::metrics::MetricsRegistry>,
    concurrency_wait_ms: Arc<std::sync::atomic::AtomicU64>,
    outcome: Arc<std::sync::Mutex<Option<EngineGateOutcome>>>,
}

impl EngineConcurrencyGate {
    fn set_outcome(&self, outcome: EngineGateOutcome) {
        *self.outcome.lock().unwrap_or_else(|p| p.into_inner()) = Some(outcome);
    }

    fn take_outcome(&self) -> Option<EngineGateOutcome> {
        self.outcome
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
    }
}

#[async_trait::async_trait]
impl sumex_runner::StepConcurrencyGate for EngineConcurrencyGate {
    fn try_acquire(
        &self,
    ) -> std::result::Result<Option<sumex_runner::ConcurrencyPermitGuard>, sumex_runner::RunnerError>
    {
        if self.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            let reason = format!(
                "run cancelled before acquiring concurrency group '{}'",
                self.group
            );
            self.set_outcome(EngineGateOutcome::Cancelled(reason.clone()));
            return Err(sumex_runner::RunnerError::ConcurrencyQueueTimedOut(reason));
        }
        if self.wave_fail_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            self.set_outcome(EngineGateOutcome::WaveCancelled);
            return Err(sumex_runner::RunnerError::ConcurrencyQueueTimedOut(
                format!("step '{}' cancelled on wave failure", self.step_id),
            ));
        }
        Ok(self
            .step_queue
            .try_acquire(&self.group, self.pipeline_limit)
            .map(|p| Box::new(p) as sumex_runner::ConcurrencyPermitGuard))
    }

    async fn acquire(
        &self,
    ) -> std::result::Result<sumex_runner::ConcurrencyPermitGuard, sumex_runner::RunnerError> {
        if self.wave_fail_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            self.set_outcome(EngineGateOutcome::WaveCancelled);
            return Err(sumex_runner::RunnerError::ConcurrencyQueueTimedOut(
                format!("step '{}' cancelled on wave failure", self.step_id),
            ));
        }
        let tx_q = self.tx.clone();
        let obs_q = self.observer.clone();
        let run_id_q = self.run_id.clone();
        let mut wave_fail_q = self.wave_fail_rx.clone();
        let on_queued = |info: crate::engine::StepQueuedInfo| {
            emit_run_event(
                &tx_q,
                obs_q.as_ref(),
                pb::RunEvent {
                    run_id: run_id_q.clone(),
                    timestamp_unix_ms: unix_now_ms(),
                    payload: Some(pb::run_event::Payload::StepQueued(pb::StepQueuedEvent {
                        step_id: info.step_id,
                        concurrency_group: info.group,
                        queue_position: info.queue_position,
                        reason: info.reason,
                    })),
                },
            );
        };
        let acquire_fut = self.step_queue.acquire(
            StepQueueRequest {
                run_id: self.run_id.clone(),
                repo_id: self.repo_id.clone(),
                pr_key: self.pr_key.clone(),
                step_id: self.step_id.clone(),
                group: self.group.clone(),
                pipeline_limit: self.pipeline_limit,
                queue_timeout: None,
            },
            self.cancel_rx.clone(),
            &on_queued,
        );
        let res = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut wave_fail_q) => {
                self.set_outcome(EngineGateOutcome::WaveCancelled);
                return Err(sumex_runner::RunnerError::ConcurrencyQueueTimedOut(
                    format!("step '{}' cancelled on wave failure", self.step_id),
                ));
            }
            res = acquire_fut => res,
        };
        match res {
            Ok(permit) => {
                let waited = permit.waited_ms();
                self.metrics.record_queue_wait_ms(waited);
                self.concurrency_wait_ms
                    .fetch_add(waited, std::sync::atomic::Ordering::SeqCst);
                Ok(Box::new(permit) as sumex_runner::ConcurrencyPermitGuard)
            }
            Err(err) => {
                let msg = err.to_string();
                if let Some(cancel) = err.downcast_ref::<RunCancelledError>() {
                    self.set_outcome(EngineGateOutcome::Cancelled(cancel.reason.clone()));
                } else if let Some(full) = err.downcast_ref::<QueueFullError>() {
                    self.set_outcome(EngineGateOutcome::QueueFull {
                        group: full.group.clone(),
                        max_depth: full.max_depth,
                    });
                }
                Err(sumex_runner::RunnerError::ConcurrencyQueueTimedOut(msg))
            }
        }
    }
}

pub(crate) const DEFAULT_STEP_STORED_MAX_DIAGNOSTICS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaveIndexAction {
    FullScan,
    IncrementalRefresh,
    Reuse,
}

pub(super) fn classify_wave_index_action(
    requires_full_scan: bool,
    dirty_paths: &[String],
) -> WaveIndexAction {
    if requires_full_scan {
        WaveIndexAction::FullScan
    } else if !dirty_paths.is_empty() {
        WaveIndexAction::IncrementalRefresh
    } else {
        WaveIndexAction::Reuse
    }
}

pub(super) fn step_mutated_in_place(retry_enabled: bool, isolates_workspace: bool) -> bool {
    !retry_enabled && !isolates_workspace
}

pub(super) fn should_defer_full_scan_until_in_flight_drains(
    requires_full_scan: bool,
    isolates_workspace: bool,
    has_in_flight: bool,
) -> bool {
    requires_full_scan && !isolates_workspace && has_in_flight
}

pub(super) fn should_compute_ast_action_key(
    cache_policy: &CachePolicy,
    ast_enabled: bool,
    all_deps_passed: bool,
) -> bool {
    *cache_policy != CachePolicy::Disabled && ast_enabled && all_deps_passed
}

use super::runner_types::{
    AbortQueuedWaitInput, DagExecutionOutcome, DagRunInput, PatchCoreInput, ProvenanceAuditInput,
    QueueWaitOutcome, SingleRunInput, TerminalRunInput, WaveCancelNotice, WaveFailure,
};

async fn await_merge_queue_signal(
    ext_cancel_rx: &mut Option<tokio::sync::watch::Receiver<bool>>,
    notified: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
    deadline: tokio::time::Instant,
) -> QueueWaitOutcome {
    tokio::select! {
        biased;
        () = wait_for_shutdown(ext_cancel_rx) => QueueWaitOutcome::Cancelled,
        () = tokio::time::sleep_until(deadline) => QueueWaitOutcome::TimedOut,
        () = notified => QueueWaitOutcome::Notified,
    }
}
async fn reacquire_run_permit(
    sem: Arc<tokio::sync::Semaphore>,
    ext_cancel_rx: &mut Option<tokio::sync::watch::Receiver<bool>>,
    deadline: tokio::time::Instant,
) -> std::result::Result<tokio::sync::OwnedSemaphorePermit, QueueWaitOutcome> {
    tokio::select! {
        biased;
        () = wait_for_shutdown(ext_cancel_rx) => Err(QueueWaitOutcome::Cancelled),
        () = tokio::time::sleep_until(deadline) => Err(QueueWaitOutcome::TimedOut),
        permit = sem.acquire_owned() => permit.map_err(|_| QueueWaitOutcome::Cancelled),
    }
}

pub(super) struct RunLeaseScopeGuard {
    pool_b: Option<Arc<crate::cluster::K8sSandboxPoolRunner>>,
    run_id: String,
    armed: bool,
}

impl RunLeaseScopeGuard {
    pub(super) fn new(
        pool_b: Option<Arc<crate::cluster::K8sSandboxPoolRunner>>,
        run_id: &str,
    ) -> Self {
        let armed = pool_b.is_some();
        Self {
            pool_b,
            run_id: run_id.to_string(),
            armed,
        }
    }

    pub(super) async fn release(mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        if let Some(pool_b) = self.pool_b.take() {
            pool_b.release_run_lease(&self.run_id).await;
        }
    }
}

impl Drop for RunLeaseScopeGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        if let Some(pool_b) = self.pool_b.take() {
            pool_b.spawn_release_run_lease(std::mem::take(&mut self.run_id));
        }
    }
}

pub(crate) fn collect_effective_run_stages(
    requested: &[Stage],
    steps: &[RunStepResult],
    dag: Option<&sumex_core::DagSpec>,
) -> Vec<Stage> {
    let mut stages = requested.to_vec();
    if let Some(dag_spec) = dag {
        for step in steps {
            if let Some(spec) = dag_spec.step_by_id(&step.step_id)
                && !stages.contains(&spec.stage)
            {
                stages.push(spec.stage);
            }
        }
    }
    stages
}
pub(crate) fn strict_slsa_required(fail_closed: bool, will_sign: bool) -> bool {
    fail_closed && will_sign
}
pub(crate) fn is_provenance_signing_authorized(
    allow_provenance_signing: bool,
    force_high_risk_isolation: bool,
    preapplied_diff: bool,
    extra_files_empty: bool,
    policy_decision: &sumex_policy::PolicyDecision,
    resolved_git_commit: Option<&str>,
) -> bool {
    allow_provenance_signing
        && !force_high_risk_isolation
        && preapplied_diff
        && extra_files_empty
        && !matches!(
            policy_decision,
            sumex_policy::PolicyDecision::HumanReviewRequired | sumex_policy::PolicyDecision::Block
        )
        && resolved_git_commit.is_some()
}
pub(crate) fn build_slsa_statement_for_run(
    input: &SlsaProvenanceInput<'_>,
    fail_closed: bool,
) -> Result<sumex_policy::SlsaStatement> {
    match build_slsa_provenance_checked(input) {
        Ok(stmt) => Ok(stmt),
        Err(err) if fail_closed => Err(anyhow::anyhow!(
            "invalid SLSA provenance input in fail-closed mode: {err}"
        )),
        Err(_) => Ok(build_slsa_provenance(input)),
    }
}

/// Composes `unified_diff` with synthetic unified-diff entries for UTF-8 untracked `extra_files`
/// not already represented in `unified_diff`, returning `None` if the result exceeds `max_bytes`.
pub(crate) fn compose_step_unified_diff(
    unified_diff: &str,
    extra_files: &[sumex_core::FileDelta],
    max_bytes: usize,
) -> Option<String> {
    if unified_diff.len() > max_bytes {
        return None;
    }
    let mut existing_paths = std::collections::HashSet::new();
    for line in unified_diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            let clean = rest
                .split('\t')
                .next()
                .unwrap_or(rest)
                .trim_end_matches('\r');
            existing_paths.insert(clean.to_string());
        }
    }
    let mut out = unified_diff.to_string();
    for delta in extra_files {
        if delta.op != sumex_core::FileDeltaOp::Upsert {
            continue;
        }
        let Ok(rel) = sumex_core::WorkspaceRelPath::parse(&delta.path) else {
            continue;
        };
        let path_owned = rel.as_path().to_string_lossy();
        let path = path_owned.as_ref();
        if existing_paths.contains(path) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&delta.content) else {
            continue;
        };
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        let mut section = format!(
            "diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n"
        );
        if !text.is_empty() {
            let lines: Vec<&str> = text.lines().collect();
            section.push_str(&format!("@@ -0,0 +1,{} @@\n", lines.len()));
            for line in lines {
                section.push('+');
                section.push_str(line);
                section.push('\n');
                if out.len().saturating_add(section.len()) > max_bytes {
                    return None;
                }
            }
        }
        if out.len().saturating_add(section.len()) > max_bytes {
            return None;
        }
        out.push_str(&section);
        existing_paths.insert(path.to_string());
    }
    Some(out)
}
fn sanitize_mutant_tsv_field(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\t' | '\r' | '\n' | '\0' => ' ',
            other => other,
        })
        .collect()
}
/// Encodes cached per-mutant outcomes into the plain TSV seed format consumed by `sumex-mutants`.
/// Stops cleanly before exceeding `max_bytes` so partial lines are never written.
pub(crate) fn encode_mutant_cache_seed(
    outcomes: &[sumex_core::StoredMutantOutcome],
    max_bytes: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in outcomes {
        if !sumex_core::is_valid_mutant_key(&entry.mutant_key)
            || !sumex_core::is_cacheable_mutant_outcome(&entry.outcome)
        {
            continue;
        }
        let line = format!(
            "{}\t{}\t{}\t{}\t{}\n",
            entry.mutant_key,
            entry.outcome,
            sanitize_mutant_tsv_field(&entry.package_name),
            sanitize_mutant_tsv_field(&entry.mutated_file),
            sanitize_mutant_tsv_field(&entry.mutant_name),
        );
        if out.len().saturating_add(line.len()) > max_bytes {
            break;
        }
        out.extend_from_slice(line.as_bytes());
    }
    out
}
/// Parses bounded TSV mutant outcome updates emitted via `SUMEX_MUTANT_CACHE_OUT`.
/// Strictly validates 64-char lowercase hex keys and `"caught"`/`"unviable"` outcomes.
pub(crate) fn decode_mutant_cache_updates(
    raw: &[u8],
    repo_id: &str,
    max_entries: usize,
) -> Vec<sumex_core::StoredMutantOutcome> {
    if repo_id.trim().is_empty() || max_entries == 0 {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(raw);
    let mut by_key: std::collections::BTreeMap<String, sumex_core::StoredMutantOutcome> =
        std::collections::BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(5, '\t');
        let (Some(key), Some(outcome), Some(pkg), Some(file), Some(name)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        if !sumex_core::is_valid_mutant_key(key)
            || !sumex_core::is_cacheable_mutant_outcome(outcome)
        {
            continue;
        }
        if !by_key.contains_key(key) && by_key.len() >= max_entries {
            break;
        }
        by_key.insert(
            key.to_string(),
            sumex_core::StoredMutantOutcome {
                mutant_key: key.to_string(),
                repo_id: repo_id.to_string(),
                outcome: outcome.to_string(),
                package_name: sanitize_mutant_tsv_field(pkg),
                mutated_file: sanitize_mutant_tsv_field(file),
                mutant_name: sanitize_mutant_tsv_field(name),
                duration_ms: 0,
            },
        );
    }
    by_key.into_values().collect()
}
/// Orders a DAG wave in Longest-Processing-Time-First (LPT) order using historical median
/// live durations, falling back to configured `timeout_ms` descending and `step_id` ascending.
pub(crate) fn sort_wave_lpt(
    wave: &mut [String],
    dag: &sumex_core::DagSpec,
    history_ms: &std::collections::HashMap<String, u64>,
) {
    wave.sort_by(|a, b| {
        let prio_a = dag
            .step_by_id(a)
            .map_or(sumex_core::StepPriority::Normal.rank(), |s| {
                s.priority.rank()
            });
        let prio_b = dag
            .step_by_id(b)
            .map_or(sumex_core::StepPriority::Normal.rank(), |s| {
                s.priority.rank()
            });
        let timeout_a = dag.step_by_id(a).map_or(0, |s| s.resources.timeout_ms);
        let timeout_b = dag.step_by_id(b).map_or(0, |s| s.resources.timeout_ms);
        let est_a = history_ms.get(a).copied().unwrap_or(timeout_a);
        let est_b = history_ms.get(b).copied().unwrap_or(timeout_b);
        prio_a
            .cmp(&prio_b)
            .then_with(|| est_b.cmp(&est_a))
            .then_with(|| timeout_b.cmp(&timeout_a))
            .then_with(|| a.cmp(b))
    });
}
pub(super) fn step_terminal_state(passed: bool, blocking: bool) -> &'static str {
    if passed {
        "PASSED"
    } else if blocking {
        "FAILED"
    } else {
        "ADVISORY_FAILED"
    }
}

pub(super) fn resolve_target_execution_plan(
    dag: &sumex_core::DagSpec,
    stages: &[sumex_core::Stage],
    target_steps: &[String],
) -> Result<(Vec<Vec<String>>, Vec<String>), sumex_core::DagError> {
    if target_steps.is_empty() {
        return Ok((dag.plan_for_stages(stages)?, Vec::new()));
    }
    let step_targets: Vec<String> = target_steps
        .iter()
        .filter(|id| dag.step_by_id(id).is_some())
        .cloned()
        .collect();
    if step_targets
        .iter()
        .any(|id| dag.step_by_id(id).is_some_and(|s| s.on_demand))
    {
        let waves = dag.plan_for_step_ids(&step_targets)?;
        let expanded: Vec<String> = waves.iter().flatten().cloned().collect();
        Ok((waves, expanded))
    } else {
        Ok((dag.validate_and_plan()?, target_steps.to_vec()))
    }
}

async fn emit_wave_cancelled_step(
    notice: WaveCancelNotice<'_>,
) -> (
    RunStepResult,
    Option<DistilledDiagnostics>,
    Vec<String>,
    bool,
    Vec<u8>,
) {
    let raw_log_cas_hash = notice
        .cas
        .put_blob(b"cancelled: sibling step in wave failed\n")
        .await
        .unwrap_or_default();
    let summary = RunStepResult {
        step_id: notice.step_id.to_string(),
        state: "CANCELLED".to_string(),
        cache_hit: "NONE".to_string(),
        duration_ms: notice.duration_ms,
        exit_code: -1,
        flaky_detected: false,
        raw_log_cas_hash,
        runner_backend: notice.runner_backend.to_string(),
        vm_boot_ms: 0,
        worker_id: None,
        l1_cache_hits: 0,
        blobs_fetched: 0,
        output_digests: Vec::new(),
        advisory: notice.advisory,
        queue_wait_ms: 0,
    };
    emit_run_event(
        notice.tx,
        notice.observer,
        pb::RunEvent {
            run_id: notice.run_id.to_string(),
            timestamp_unix_ms: unix_now_ms(),
            payload: Some(pb::run_event::Payload::StepFinished(
                pb::StepFinishedEvent {
                    summary: Some(step_to_pb(&summary)),
                },
            )),
        },
    );
    (summary, None, Vec::new(), false, Vec::new())
}
impl SumexEngine {
    pub async fn execute_patch(&self, sub: PatchSubmission) -> Result<RunResult> {
        self.execute_patch_with_events(sub, None).await
    }

    pub async fn execute_patch_with_events(
        &self,
        sub: PatchSubmission,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
    ) -> Result<RunResult> {
        self.execute_patch_with_events_and_id(sub, observer, None)
            .await
    }

    pub(crate) async fn execute_patch_with_events_and_id(
        &self,
        sub: PatchSubmission,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
        explicit_run_id: Option<String>,
    ) -> Result<RunResult> {
        let base_repo = self.resolve_repo_path(&sub.repo_id);
        self.execute_patch_inner(
            sub,
            TrustedExecutionOptions {
                trusted_base_repo: base_repo,
                ..Default::default()
            },
            observer,
            explicit_run_id,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn execute_patch_in_dir(
        &self,
        sub: PatchSubmission,
        trusted_base_repo: PathBuf,
    ) -> Result<RunResult> {
        self.execute_patch_with_events_in_dir(sub, trusted_base_repo, None)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn execute_patch_with_events_in_dir(
        &self,
        sub: PatchSubmission,
        trusted_base_repo: PathBuf,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
    ) -> Result<RunResult> {
        self.execute_patch_inner(
            sub,
            TrustedExecutionOptions {
                trusted_base_repo: Some(trusted_base_repo),
                ..Default::default()
            },
            observer,
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn execute_patch_with_options_and_id(
        &self,
        sub: PatchSubmission,
        options: TrustedExecutionOptions,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
        explicit_run_id: Option<String>,
    ) -> Result<RunResult> {
        self.execute_patch_inner(sub, options, observer, explicit_run_id)
            .await
    }

    pub(crate) async fn execute_patch_with_options(
        &self,
        sub: PatchSubmission,
        options: TrustedExecutionOptions,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
    ) -> Result<RunResult> {
        self.execute_patch_inner(sub, options, observer, None).await
    }

    async fn execute_patch_inner(
        &self,
        sub: PatchSubmission,
        options: TrustedExecutionOptions,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
        explicit_run_id: Option<String>,
    ) -> Result<RunResult> {
        struct RunExecutionGuard<'a> {
            engine: &'a SumexEngine,
            run_id: String,
            queued_in_mq: bool,
            cancel_fwd_task: Option<tokio::task::JoinHandle<()>>,
        }

        impl Drop for RunExecutionGuard<'_> {
            fn drop(&mut self) {
                if let Some(handle) = self.cancel_fwd_task.take() {
                    handle.abort();
                }
                self.engine.unregister_cancellation(&self.run_id);
                self.engine.unregister_events(&self.run_id);
                self.engine
                    .merge_coordinator
                    .unregister_waiter(&self.run_id);
                if self.queued_in_mq {
                    let lane_key = self
                        .engine
                        .merge_coordinator
                        .take_entry(&self.run_id)
                        .map(|m| m.lane_key);
                    let (invalidated, lane_has_more) = {
                        let mut mq = self
                            .engine
                            .merge_queue
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let report = mq.report_outcome_for_epoch(&self.run_id, None, false);
                        let has_more = lane_key
                            .as_ref()
                            .is_some_and(|lk| lane_has_pending_entries(&mq, lk));
                        (report.invalidated_patch_ids, has_more)
                    };
                    if let Some(lk) = lane_key {
                        self.engine
                            .merge_coordinator
                            .clear_lane_if_empty(&lk, lane_has_more);
                    }
                    self.engine
                        .merge_coordinator
                        .cancel_invalidated(&invalidated);
                    self.queued_in_mq = false;
                }
            }
        }

        let mut run_permit = Some(
            self.active_run_semaphore
                .clone()
                .try_acquire_owned()
                .map_err(|_| anyhow::Error::new(ServerOverloadedError))?,
        );
        let _active_run = self.cas.enter_active_run();
        let run_id = explicit_run_id.unwrap_or_else(|| format!("run_{}", Ulid::generate()));
        let tx = self.register_events(&run_id);
        let mut options = options;
        let registered_cancel_rx = self.register_cancellation(&run_id);
        let (merged_cancel_rx, cancel_fwd_task) =
            merge_cancel_receivers(options.cancel_rx, self.shutdown_rx(), registered_cancel_rx);
        options.cancel_rx = Some(merged_cancel_rx);
        let mut guard = RunExecutionGuard {
            engine: self,
            run_id: run_id.clone(),
            queued_in_mq: false,
            cancel_fwd_task,
        };

        self.execute_patch_core(PatchCoreInput {
            run_id: &run_id,
            tx: &tx,
            queued_in_mq: &mut guard.queued_in_mq,
            run_permit: &mut run_permit,
            sub,
            options,
            observer,
        })
        .await
    }

    async fn execute_patch_core(&self, input: PatchCoreInput<'_>) -> Result<RunResult> {
        let PatchCoreInput {
            run_id,
            tx,
            queued_in_mq,
            run_permit,
            sub,
            options,
            observer,
        } = input;
        let base_repo = options.trusted_base_repo.clone();
        let t0 = Instant::now();
        let run_id = run_id.to_string();

        let is_agent = sub.actor.kind == "AGENT";
        if options.cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(anyhow::Error::new(RunCancelledError {
                reason: "run cancelled before materialization".to_string(),
            }));
        }
        let initial_ws = {
            let _mat_guard = match options.materialize_lock.as_ref() {
                Some(lock) => Some(lock.lock().await),
                None => None,
            };
            let base_repo_mat = base_repo.clone();
            let base_commit_mat = sub.base_commit.clone();
            let unified_diff_mat = sub.unified_diff.clone();
            let extra_files_mat = sub.extra_files.clone();
            let apply_unified_diff = !sub.preapplied_diff;
            let ws_res = tokio::task::spawn_blocking(move || {
                VirtualWorkspace::materialize_with_options(
                    base_repo_mat.as_deref(),
                    &base_commit_mat,
                    &unified_diff_mat,
                    &extra_files_mat,
                    apply_unified_diff,
                )
            })
            .await
            .context("virtual workspace materialization task panicked")?
            .map_err(|e| anyhow::anyhow!("failed to materialize virtual workspace: {e}"))?;
            drop(_mat_guard);
            ws_res
        };

        // 1. Individual policy evaluation (Stage 1: Secrets, `.sumex/`, Test Integrity Delta; Stage 2: Blast Radius)
        let mut preimages = initial_ws.extra_file_preimages.clone();
        let policy_files: Vec<PolicyFileDelta> = sub
            .extra_files
            .iter()
            .map(|d| {
                let prev = preimages.get(&d.path).cloned();
                let op = match d.op {
                    sumex_core::FileDeltaOp::Upsert => {
                        preimages.insert(d.path.clone(), d.content.clone());
                        PolicyFileOp::Upsert
                    }
                    sumex_core::FileDeltaOp::Delete => {
                        preimages.remove(&d.path);
                        PolicyFileOp::Delete
                    }
                };
                PolicyFileDelta {
                    path: d.path.clone(),
                    op,
                    content: d.content.clone(),
                    previous_content: prev,
                }
            })
            .collect();
        let individual_policy = self.evaluate_patch_with_options(
            is_agent,
            &initial_ws.touched_paths,
            &sub.unified_diff,
            &policy_files,
            &initial_ws.root,
            &options,
        );

        // Hard block on critical policy violations before enqueueing or executing untrusted code.
        if individual_policy.decision == PolicyDecision::Block {
            emit_run_event(
                tx,
                observer.as_ref(),
                pb::RunEvent {
                    run_id: run_id.clone(),
                    timestamp_unix_ms: unix_now_ms(),
                    payload: Some(pb::run_event::Payload::PolicyEvaluated(
                        pb::PolicyEvaluatedEvent {
                            policy: Some(policy_to_pb(&individual_policy)),
                        },
                    )),
                },
            );
            return self
                .finalize_terminal_run(TerminalRunInput {
                    run_id: &run_id,
                    sub: &sub,
                    tx,
                    observer: observer.as_ref(),
                    virtual_tree_hash: &initial_ws.virtual_tree_hash,
                    final_state: "BLOCKED_BY_POLICY",
                    patch_to_feedback_ms: t0.elapsed().as_millis() as u64,
                    policy_eval: individual_policy,
                    steps: vec![],
                    diagnostics: vec![],
                    eval_verdicts: vec![],
                    dag: None,
                    pipeline_sha256: None,
                    head_sha: options.head_sha.as_deref(),
                    best_effort: false,
                })
                .await;
        }

        if should_bypass_speculative_queue(
            sub.speculative_queue,
            options.force_high_risk_isolation,
            &initial_ws.touched_paths,
        ) {
            return self
                .execute_single_non_queued(
                    tx,
                    SingleRunInput {
                        run_id,
                        sub,
                        options,
                        observer,
                        ws: initial_ws,
                        policy_eval: individual_policy,
                        t0,
                    },
                )
                .await;
        }

        // Speculative OCC merge queue execution path: `[P1]`, `[P1+P2]`, `[P1..Pk]`.
        let lane_key = (sub.repo_id.clone(), sub.base_commit.clone());
        let mut ext_cancel_rx = options.cancel_rx.clone();
        let wait_timeout = self.merge_queue_config.effective_wait_timeout();
        let wait_deadline = tokio::time::Instant::now() + wait_timeout;
        // Backpressure new admissions when `lane_promoted` reaches depth 64 instead of silently
        // truncating layers required by in-flight patches on this lane.
        loop {
            let notified = self.merge_coordinator.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.merge_coordinator.promoted_layer_count(&lane_key)
                < crate::engine::merge_queue_exec::MAX_PROMOTED_LAYERS_PER_LANE
            {
                break;
            }
            drop(run_permit.take());
            match await_merge_queue_signal(&mut ext_cancel_rx, notified, wait_deadline).await {
                QueueWaitOutcome::Notified => continue,
                QueueWaitOutcome::Cancelled => {
                    return Err(anyhow::Error::new(RunCancelledError {
                        reason:
                            "run cancelled while waiting for merge queue promoted lane depth to drain"
                                .to_string(),
                    }));
                }
                QueueWaitOutcome::TimedOut => {
                    return Err(anyhow::anyhow!(
                        "speculative merge queue lane promoted layer depth ({}) reached for base_commit '{}'; rebase onto latest head or retry after lane drains",
                        crate::engine::merge_queue_exec::MAX_PROMOTED_LAYERS_PER_LANE,
                        sub.base_commit
                    ));
                }
            }
        }
        let enqueued = {
            let mut mq = self
                .merge_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            mq.enqueue(QueuedPatch {
                patch_id: run_id.clone(),
                repo_id: sub.repo_id.clone(),
                base_commit: sub.base_commit.clone(),
                touched_paths: initial_ws.touched_paths.clone(),
                unified_diff: sub.unified_diff.clone(),
                extra_files: sub.extra_files.clone(),
                status: QueueItemStatus::Pending,
            })
        };
        if !enqueued {
            return self
                .execute_single_non_queued(
                    tx,
                    SingleRunInput {
                        run_id,
                        sub,
                        options,
                        observer,
                        ws: initial_ws,
                        policy_eval: individual_policy,
                        t0,
                    },
                )
                .await;
        }
        *queued_in_mq = true;
        self.merge_coordinator.register_entry(
            run_id.clone(),
            MergeEntryMeta {
                lane_key: lane_key.clone(),
                apply_unified_diff: !sub.preapplied_diff,
                is_agent,
                force_high_risk_isolation: options.force_high_risk_isolation,
                trusted_pipeline_ts: options.trusted_pipeline_ts.clone(),
                base_repo: base_repo.clone(),
                touched_paths: initial_ws.touched_paths.clone(),
                policy_files: policy_files.clone(),
                individual_policy: individual_policy.clone(),
                pr_number: options.pr_number,
                head_sha: options.head_sha.clone(),
                epoch_cancel_tx: None,
            },
        );

        let mut initial_ws_opt = Some(initial_ws);
        let mut respec_retries: usize = 0;

        'spec: loop {
            let notified = self.merge_coordinator.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if ext_cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                let err = anyhow::Error::new(RunCancelledError {
                    reason: "run cancelled before starting speculative batch".to_string(),
                });
                self.reject_and_cleanup_queue_entry(&run_id, &lane_key, None, queued_in_mq);
                let _ = self
                    .finalize_terminal_run(TerminalRunInput {
                        run_id: &run_id,
                        sub: &sub,
                        tx,
                        observer: observer.as_ref(),
                        virtual_tree_hash: "",
                        final_state: "CANCELLED",
                        patch_to_feedback_ms: t0.elapsed().as_millis() as u64,
                        policy_eval: individual_policy,
                        steps: vec![],
                        diagnostics: vec![],
                        eval_verdicts: vec![],
                        dag: None,
                        pipeline_sha256: None,
                        head_sha: None,
                        best_effort: true,
                    })
                    .await;
                return Err(err);
            }

            let max_depth = self.merge_queue_config.effective_depth().max(1);
            let (lane_promoting, stack_opt) = {
                let mut mq = self
                    .merge_queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if mq.is_lane_promoting(&lane_key.0, &lane_key.1) {
                    (true, None)
                } else {
                    let _ = mq.plan_speculative_batches(max_depth);
                    (false, mq.patch_stack_for(&run_id, max_depth))
                }
            };
            if lane_promoting {
                drop(run_permit.take());
                match await_merge_queue_signal(&mut ext_cancel_rx, notified, wait_deadline).await {
                    QueueWaitOutcome::Notified => continue,
                    outcome => {
                        return Err(self
                            .abort_queued_wait(AbortQueuedWaitInput {
                                outcome,
                                cancel_reason: "run cancelled while waiting for lane promotion barrier",
                                wait_timeout,
                                run_id: &run_id,
                                lane_key: &lane_key,
                                queued_in_mq,
                                sub: &sub,
                                tx,
                                observer: observer.as_ref(),
                                t0,
                                policy_eval: individual_policy,
                            })
                            .await);
                    }
                }
            }

            let Some(stack) = stack_opt else {
                let in_queue = {
                    let mq = self
                        .merge_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    queue_contains_patch(&mq, &run_id)
                };
                if !in_queue {
                    self.reject_and_cleanup_queue_entry(&run_id, &lane_key, None, queued_in_mq);
                    return Err(anyhow::anyhow!(
                        "speculative merge queue entry '{run_id}' disappeared before completion"
                    ));
                }
                drop(run_permit.take());
                match await_merge_queue_signal(&mut ext_cancel_rx, notified, wait_deadline).await {
                    QueueWaitOutcome::Notified => continue,
                    outcome => {
                        return Err(self
                            .abort_queued_wait(AbortQueuedWaitInput {
                                outcome,
                                cancel_reason: "run cancelled while waiting for speculative merge slot",
                                wait_timeout,
                                run_id: &run_id,
                                lane_key: &lane_key,
                                queued_in_mq,
                                sub: &sub,
                                tx,
                                observer: observer.as_ref(),
                                t0,
                                policy_eval: individual_policy,
                            })
                            .await);
                    }
                }
            };

            if stack.has_path_conflict {
                drop(run_permit.take());
                match await_merge_queue_signal(&mut ext_cancel_rx, notified, wait_deadline).await {
                    QueueWaitOutcome::Notified => continue,
                    outcome => {
                        return Err(self
                            .abort_queued_wait(AbortQueuedWaitInput {
                                outcome,
                                cancel_reason: "run cancelled while waiting for conflicting patch ahead",
                                wait_timeout,
                                run_id: &run_id,
                                lane_key: &lane_key,
                                queued_in_mq,
                                sub: &sub,
                                tx,
                                observer: observer.as_ref(),
                                t0,
                                policy_eval: individual_policy,
                            })
                            .await);
                    }
                }
            }

            if run_permit.is_none() {
                match reacquire_run_permit(
                    Arc::clone(&self.active_run_semaphore),
                    &mut ext_cancel_rx,
                    wait_deadline,
                )
                .await
                {
                    Ok(permit) => *run_permit = Some(permit),
                    Err(outcome) => {
                        return Err(self
                            .abort_queued_wait(AbortQueuedWaitInput {
                                outcome,
                                cancel_reason: "run cancelled while waiting for execution permit",
                                wait_timeout,
                                run_id: &run_id,
                                lane_key: &lane_key,
                                queued_in_mq,
                                sub: &sub,
                                tx,
                                observer: observer.as_ref(),
                                t0,
                                policy_eval: individual_policy,
                            })
                            .await);
                    }
                }
            }

            let epoch = stack.speculation_epoch;
            let promoted = self.merge_coordinator.promoted_layers(&lane_key);
            let total_layers = promoted.len().saturating_add(stack.patches.len());

            // Collect per-patch metadata for all active stack layers so we preserve apply flags and policies.
            struct StackLayerMeta {
                apply_unified_diff: bool,
                is_agent: bool,
                force_high_risk_isolation: bool,
                trusted_pipeline_ts: Option<String>,
                touched_paths: Vec<String>,
                policy_files: Vec<PolicyFileDelta>,
            }
            let mut layer_metas: Vec<StackLayerMeta> = Vec::with_capacity(stack.patches.len());
            for p in &stack.patches {
                if let Some(m) = self.merge_coordinator.entry_meta(&p.patch_id) {
                    layer_metas.push(StackLayerMeta {
                        apply_unified_diff: m.apply_unified_diff,
                        is_agent: m.is_agent,
                        force_high_risk_isolation: m.force_high_risk_isolation,
                        trusted_pipeline_ts: m.trusted_pipeline_ts,
                        touched_paths: m.touched_paths,
                        policy_files: m.policy_files,
                    });
                } else {
                    layer_metas.push(StackLayerMeta {
                        apply_unified_diff: true,
                        is_agent: false,
                        force_high_risk_isolation: false,
                        trusted_pipeline_ts: None,
                        touched_paths: p.touched_paths.clone(),
                        policy_files: Vec::new(),
                    });
                }
            }
            let active_trust: Vec<(bool, Option<&str>)> = layer_metas
                .iter()
                .map(|m| {
                    (
                        m.force_high_risk_isolation,
                        m.trusted_pipeline_ts.as_deref(),
                    )
                })
                .collect();
            let effective_options = resolve_stack_trust_options(&options, &promoted, &active_trust);
            let stack_force_high_risk = effective_options.force_high_risk_isolation;

            let active_ws = if total_layers == 1
                && let Some(reused) = initial_ws_opt.take()
            {
                reused
            } else {
                struct OwnedStackLayer {
                    patch_id: String,
                    unified_diff: String,
                    extra_files: Vec<sumex_core::FileDelta>,
                    apply_unified_diff: bool,
                }
                let mut owned_layers: Vec<OwnedStackLayer> = Vec::with_capacity(total_layers);
                for pr in &promoted {
                    owned_layers.push(OwnedStackLayer {
                        patch_id: pr.patch_id.clone(),
                        unified_diff: pr.unified_diff.clone(),
                        extra_files: pr.extra_files.clone(),
                        apply_unified_diff: pr.apply_unified_diff,
                    });
                }
                for (p, m) in stack.patches.iter().zip(layer_metas.iter()) {
                    owned_layers.push(OwnedStackLayer {
                        patch_id: p.patch_id.clone(),
                        unified_diff: p.unified_diff.clone(),
                        extra_files: p.extra_files.clone(),
                        apply_unified_diff: m.apply_unified_diff,
                    });
                }
                let base_repo_mat = base_repo.clone();
                let base_commit_mat = sub.base_commit.clone();
                let _mat_guard = match options.materialize_lock.as_ref() {
                    Some(lock) => Some(lock.lock().await),
                    None => None,
                };
                let stack_res = tokio::task::spawn_blocking(move || {
                    let stack_layers: Vec<StackPatch<'_>> = owned_layers
                        .iter()
                        .map(|layer| StackPatch {
                            patch_id: &layer.patch_id,
                            unified_diff: &layer.unified_diff,
                            extra_files: &layer.extra_files,
                            apply_unified_diff: layer.apply_unified_diff,
                        })
                        .collect();
                    VirtualWorkspace::materialize_stack(
                        base_repo_mat.as_deref(),
                        &base_commit_mat,
                        &stack_layers,
                    )
                })
                .await
                .context("stacked virtual workspace materialization task panicked")?;
                drop(_mat_guard);
                match stack_res {
                    Ok(ws) => ws,
                    Err(PatchError::StackConflict { patch_id, reason }) => {
                        if should_wait_after_stack_conflict(stack.patches.len()) {
                            drop(run_permit.take());
                            match await_merge_queue_signal(
                                &mut ext_cancel_rx,
                                notified,
                                wait_deadline,
                            )
                            .await
                            {
                                QueueWaitOutcome::Notified => continue,
                                outcome => {
                                    return Err(self
                                        .abort_queued_wait(AbortQueuedWaitInput {
                                            outcome,
                                            cancel_reason: "run cancelled after stack conflict wait",
                                            wait_timeout,
                                            run_id: &run_id,
                                            lane_key: &lane_key,
                                            queued_in_mq,
                                            sub: &sub,
                                            tx,
                                            observer: observer.as_ref(),
                                            t0,
                                            policy_eval: individual_policy,
                                        })
                                        .await);
                                }
                            }
                        }
                        self.reject_and_cleanup_queue_entry(
                            &run_id,
                            &lane_key,
                            Some(epoch),
                            queued_in_mq,
                        );
                        let conflict_msg =
                            format!("stacked patch conflict on '{patch_id}': {reason}");
                        let _ = self
                            .finalize_terminal_run(TerminalRunInput {
                                run_id: &run_id,
                                sub: &sub,
                                tx,
                                observer: observer.as_ref(),
                                virtual_tree_hash: "",
                                final_state: "FAILED",
                                patch_to_feedback_ms: t0.elapsed().as_millis() as u64,
                                policy_eval: individual_policy,
                                steps: vec![],
                                diagnostics: vec![],
                                eval_verdicts: vec![],
                                dag: None,
                                pipeline_sha256: None,
                                head_sha: None,
                                best_effort: true,
                            })
                            .await;
                        return Err(anyhow::anyhow!(conflict_msg));
                    }
                    Err(e) => {
                        return Err(anyhow::anyhow!(
                            "failed to materialize stacked virtual workspace: {e}"
                        ));
                    }
                }
            };

            // Re-evaluate combined PolicyEngine across all layers in this speculative stack.
            let policy_eval = if total_layers == 1 {
                individual_policy.clone()
            } else {
                let mut policy_layers: Vec<PolicyStackLayer<'_>> = Vec::with_capacity(total_layers);
                for pr in &promoted {
                    policy_layers.push(PolicyStackLayer {
                        is_agent: pr.is_agent,
                        touched_paths: &pr.touched_paths,
                        unified_diff: &pr.unified_diff,
                        file_deltas: &pr.policy_files,
                    });
                }
                for (p, m) in stack.patches.iter().zip(layer_metas.iter()) {
                    policy_layers.push(PolicyStackLayer {
                        is_agent: m.is_agent,
                        touched_paths: &m.touched_paths,
                        unified_diff: &p.unified_diff,
                        file_deltas: &m.policy_files,
                    });
                }
                let combined = evaluate_combined_stack_policy(&self.policy, &policy_layers);
                preserve_individual_policy_floor(
                    combined,
                    &individual_policy,
                    stack_force_high_risk,
                )
            };
            if policy_eval.decision == PolicyDecision::Block {
                self.reject_and_cleanup_queue_entry(&run_id, &lane_key, Some(epoch), queued_in_mq);
                return self
                    .finalize_terminal_run(TerminalRunInput {
                        run_id: &run_id,
                        sub: &sub,
                        tx,
                        observer: observer.as_ref(),
                        virtual_tree_hash: &active_ws.virtual_tree_hash,
                        final_state: "BLOCKED_BY_POLICY",
                        patch_to_feedback_ms: t0.elapsed().as_millis() as u64,
                        policy_eval,
                        steps: vec![],
                        diagnostics: vec![],
                        eval_verdicts: vec![],
                        dag: None,
                        pipeline_sha256: None,
                        head_sha: options.head_sha.as_deref(),
                        best_effort: false,
                    })
                    .await;
            }

            emit_run_event(
                tx,
                observer.as_ref(),
                pb::RunEvent {
                    run_id: run_id.clone(),
                    timestamp_unix_ms: unix_now_ms(),
                    payload: Some(pb::run_event::Payload::PolicyEvaluated(
                        pb::PolicyEvaluatedEvent {
                            policy: Some(policy_to_pb(&policy_eval)),
                        },
                    )),
                },
            );

            // Register epoch-scoped invalidation cancel channel and verify epoch did not race.
            let (epoch_cancel_tx, mut epoch_cancel_rx) = tokio::sync::watch::channel(false);
            self.merge_coordinator
                .register_epoch_cancel(&run_id, epoch, epoch_cancel_tx);
            let epoch_still_valid = {
                let mq = self
                    .merge_queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                mq.speculation_epoch(&run_id) == Some(epoch)
            };
            if !epoch_still_valid {
                self.merge_coordinator.clear_epoch_cancel(&run_id, epoch);
                respec_retries = respec_retries.saturating_add(1);
                if exceeded_respec_retries(respec_retries) {
                    self.reject_and_cleanup_queue_entry(&run_id, &lane_key, None, queued_in_mq);
                    drop(active_ws);
                    return Err(anyhow::anyhow!(
                        "speculative merge queue exceeded max re-speculation retries ({MAX_SPECULATION_RETRIES})"
                    ));
                }
                continue;
            }

            let was_respec_invalidation = Arc::new(AtomicBool::new(false));
            let was_respec_fwd = Arc::clone(&was_respec_invalidation);
            let (combined_tx, combined_rx) = tokio::sync::watch::channel(false);
            let mut ext_fwd = ext_cancel_rx.clone();
            let fwd_handle = tokio::spawn(async move {
                tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut ext_fwd) => {
                        let _ = combined_tx.send(true);
                    }
                    changed = epoch_cancel_rx.changed() => {
                        if changed.is_ok() && *epoch_cancel_rx.borrow() {
                            was_respec_fwd.store(true, Ordering::Release);
                            let _ = combined_tx.send(true);
                        }
                    }
                }
            });

            let exec_res = self
                .run_dag_and_evals(DagRunInput {
                    run_id: &run_id,
                    tx,
                    sub: &sub,
                    options: &effective_options,
                    observer: observer.as_ref(),
                    ws: &active_ws,
                    policy_eval: &policy_eval,
                    cancel_rx_run: Some(combined_rx),
                })
                .await;

            fwd_handle.abort();
            self.merge_coordinator.clear_epoch_cancel(&run_id, epoch);

            let outcome = match exec_res {
                Ok(out) => out,
                Err(wave_err) => {
                    let ext_cancelled = ext_cancel_rx.as_ref().is_some_and(|rx| *rx.borrow());
                    if should_retry_after_wave_error(
                        is_run_cancelled_error(&wave_err.err),
                        was_respec_invalidation.load(Ordering::Acquire),
                        ext_cancelled,
                    ) {
                        drop(active_ws);
                        respec_retries = respec_retries.saturating_add(1);
                        if exceeded_respec_retries(respec_retries) {
                            self.reject_and_cleanup_queue_entry(
                                &run_id,
                                &lane_key,
                                None,
                                queued_in_mq,
                            );
                            return Err(anyhow::anyhow!(
                                "speculative merge queue exceeded max re-speculation retries ({MAX_SPECULATION_RETRIES})"
                            ));
                        }
                        continue;
                    }
                    let expected = if ext_cancelled { None } else { Some(epoch) };
                    self.reject_and_cleanup_queue_entry(&run_id, &lane_key, expected, queued_in_mq);
                    let term_state = if is_run_cancelled_error(&wave_err.err) {
                        "CANCELLED"
                    } else {
                        "FAILED"
                    };
                    let _ = self
                        .finalize_terminal_run(TerminalRunInput {
                            run_id: &run_id,
                            sub: &sub,
                            tx,
                            observer: observer.as_ref(),
                            virtual_tree_hash: &active_ws.virtual_tree_hash,
                            final_state: term_state,
                            patch_to_feedback_ms: t0.elapsed().as_millis() as u64,
                            policy_eval,
                            steps: wave_err.step_results,
                            diagnostics: wave_err.diagnostics,
                            eval_verdicts: vec![],
                            dag: wave_err.dag.as_deref(),
                            pipeline_sha256: None,
                            head_sha: options.head_sha.as_deref(),
                            best_effort: true,
                        })
                        .await;
                    drop(active_ws);
                    return Err(wave_err.err);
                }
            };

            let passed = !outcome.any_failed;
            let (report, lane_has_more, entered_promotion) = {
                let mut mq = self
                    .merge_queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let report = mq.report_outcome_for_epoch(&run_id, Some(epoch), passed);
                let entered = passed
                    && report.accepted
                    && report.status_after == Some(QueueItemStatus::Merged);
                if entered {
                    mq.begin_lane_promotion(&lane_key.0, &lane_key.1);
                }
                let has_more = lane_has_pending_entries(&mq, &lane_key);
                (report, has_more, entered)
            };
            let mut promotion_guard = entered_promotion.then(|| {
                LanePromotionGuard::new(
                    &self.merge_queue,
                    Arc::clone(&self.merge_coordinator.notify),
                    lane_key.clone(),
                )
            });
            if !report.accepted {
                drop(active_ws);
                respec_retries = respec_retries.saturating_add(1);
                if exceeded_respec_retries(respec_retries) {
                    self.reject_and_cleanup_queue_entry(&run_id, &lane_key, None, queued_in_mq);
                    return Err(anyhow::anyhow!(
                        "speculative merge queue exceeded max re-speculation retries ({MAX_SPECULATION_RETRIES})"
                    ));
                }
                continue;
            }
            *queued_in_mq = false;

            if !passed {
                let _ = self.merge_coordinator.take_entry(&run_id);
                self.merge_coordinator
                    .clear_lane_if_empty(&lane_key, lane_has_more);
                self.merge_coordinator
                    .cancel_invalidated(&report.invalidated_patch_ids);
            } else if report.status_after == Some(QueueItemStatus::Merged) {
                let lane_merge_guard = self.merge_coordinator.lock_lane_merge(&lane_key).await;
                let mut promoted_pairs = Vec::with_capacity(report.promoted_patches.len());
                for p in &report.promoted_patches {
                    if let Some(meta) = self.merge_coordinator.take_entry(&p.patch_id) {
                        promoted_pairs.push((p.clone(), meta));
                    }
                }
                let mut invalidated_downstream = Vec::new();
                if self.merge_queue_config.auto_merge_mode != AutoMergeMode::Disabled
                    && !promoted_pairs.is_empty()
                {
                    let (merged_layers, unmerged_ids, advanced_oid, promoted_outcomes) = self
                        .execute_promoted_merges(
                            &lane_key,
                            &promoted_pairs,
                            &active_ws.virtual_tree_hash,
                            &sub.actor,
                        )
                        .await;
                    for (pid, status) in promoted_outcomes {
                        if pid != run_id {
                            self.merge_coordinator.record_promoted_outcome(pid, status);
                        }
                    }
                    {
                        let mut mq = self
                            .merge_queue
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if !unmerged_ids.is_empty() {
                            invalidated_downstream = mq.demote_unmerged_and_invalidate_lane(
                                &lane_key.0,
                                &lane_key.1,
                                &unmerged_ids,
                            );
                        }
                        let has_more_now = lane_has_pending_entries(&mq, &lane_key);
                        self.merge_coordinator.set_lane_head_oid(
                            &lane_key,
                            advanced_oid,
                            has_more_now,
                        );
                        self.merge_coordinator.record_promoted_layers(
                            &lane_key,
                            merged_layers,
                            has_more_now,
                        );
                        if let Some(ref mut guard) = promotion_guard {
                            guard.finish_locked(&mut mq);
                        }
                    }
                } else {
                    let promoted_layers = promoted_pairs
                        .iter()
                        .map(|(p, meta)| promoted_layer_from_meta(p, meta))
                        .collect();
                    let mut mq = self
                        .merge_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let has_more_now = lane_has_pending_entries(&mq, &lane_key);
                    self.merge_coordinator.record_promoted_layers(
                        &lane_key,
                        promoted_layers,
                        has_more_now,
                    );
                    if let Some(ref mut guard) = promotion_guard {
                        guard.finish_locked(&mut mq);
                    }
                }
                drop(promotion_guard);
                drop(lane_merge_guard);
                let lane_has_more_after = {
                    let mq = self
                        .merge_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    lane_has_pending_entries(&mq, &lane_key)
                };
                self.merge_coordinator
                    .clear_lane_if_empty(&lane_key, lane_has_more_after);
                self.merge_coordinator
                    .cancel_invalidated(&invalidated_downstream);
            } else {
                // PassedWaitingHead: keep MergeEntryMeta registered and wait until lane head
                // either promotes this patch to Merged or fails and invalidates it back to Pending.
                *queued_in_mq = true;
                let virtual_tree_hash_saved = active_ws.virtual_tree_hash.clone();
                drop(active_ws);
                drop(run_permit.take());
                self.merge_coordinator.notify_waiters();

                loop {
                    let wait_notified = self.merge_coordinator.notify.notified();
                    tokio::pin!(wait_notified);
                    wait_notified.as_mut().enable();

                    let (status_now, lane_promoting) = {
                        let mq = self
                            .merge_queue
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        (
                            mq.item_status(&run_id),
                            mq.is_lane_promoting(&lane_key.0, &lane_key.1),
                        )
                    };
                    match status_now {
                        None | Some(QueueItemStatus::Merged | QueueItemStatus::Rejected)
                            if !lane_promoting =>
                        {
                            *queued_in_mq = false;
                            let promoted_outcome =
                                self.merge_coordinator.take_promoted_outcome(&run_id);
                            let (waiter_state, waiter_err) =
                                promoted_waiter_outcome(&run_id, promoted_outcome);
                            let finalized = self
                                .finalize_terminal_run(TerminalRunInput {
                                    run_id: &run_id,
                                    sub: &sub,
                                    tx,
                                    observer: observer.as_ref(),
                                    virtual_tree_hash: &virtual_tree_hash_saved,
                                    final_state: waiter_state,
                                    patch_to_feedback_ms: t0.elapsed().as_millis() as u64,
                                    policy_eval,
                                    steps: outcome.step_results,
                                    diagnostics: outcome.diagnostics,
                                    eval_verdicts: outcome.eval_verdicts,
                                    dag: Some(&outcome.dag),
                                    pipeline_sha256: outcome.pipeline_sha256.as_deref(),
                                    head_sha: options.head_sha.as_deref(),
                                    best_effort: false,
                                })
                                .await;
                            if let Some(err) = waiter_err {
                                return Err(err);
                            }
                            return finalized;
                        }
                        None | Some(QueueItemStatus::Merged | QueueItemStatus::Rejected) => {
                            match await_merge_queue_signal(
                                &mut ext_cancel_rx,
                                wait_notified,
                                wait_deadline,
                            )
                            .await
                            {
                                QueueWaitOutcome::Notified => continue,
                                outcome => {
                                    return Err(self
                                        .abort_queued_wait(AbortQueuedWaitInput {
                                            outcome,
                                            cancel_reason: "run cancelled while waiting for lane head promotion to finish",
                                            wait_timeout,
                                            run_id: &run_id,
                                            lane_key: &lane_key,
                                            queued_in_mq,
                                            sub: &sub,
                                            tx,
                                            observer: observer.as_ref(),
                                            t0,
                                            policy_eval: individual_policy,
                                        })
                                        .await);
                                }
                            }
                        }
                        Some(QueueItemStatus::Pending) => {
                            respec_retries = respec_retries.saturating_add(1);
                            if exceeded_respec_retries(respec_retries) {
                                self.reject_and_cleanup_queue_entry(
                                    &run_id,
                                    &lane_key,
                                    None,
                                    queued_in_mq,
                                );
                                return Err(anyhow::anyhow!(
                                    "speculative merge queue exceeded max re-speculation retries ({MAX_SPECULATION_RETRIES})"
                                ));
                            }
                            continue 'spec;
                        }
                        Some(QueueItemStatus::PassedWaitingHead | QueueItemStatus::Speculating) => {
                            match await_merge_queue_signal(
                                &mut ext_cancel_rx,
                                wait_notified,
                                wait_deadline,
                            )
                            .await
                            {
                                QueueWaitOutcome::Notified => continue,
                                outcome => {
                                    return Err(self
                                        .abort_queued_wait(AbortQueuedWaitInput {
                                            outcome,
                                            cancel_reason: "run cancelled while waiting for lane head merge",
                                            wait_timeout,
                                            run_id: &run_id,
                                            lane_key: &lane_key,
                                            queued_in_mq,
                                            sub: &sub,
                                            tx,
                                            observer: observer.as_ref(),
                                            t0,
                                            policy_eval: individual_policy,
                                        })
                                        .await);
                                }
                            }
                        }
                    }
                }
            }

            let final_state = if outcome.any_failed {
                "FAILED"
            } else {
                "PASSED"
            };
            return self
                .finalize_terminal_run(TerminalRunInput {
                    run_id: &run_id,
                    sub: &sub,
                    tx,
                    observer: observer.as_ref(),
                    virtual_tree_hash: &active_ws.virtual_tree_hash,
                    final_state,
                    patch_to_feedback_ms: t0.elapsed().as_millis() as u64,
                    policy_eval,
                    steps: outcome.step_results,
                    diagnostics: outcome.diagnostics,
                    eval_verdicts: outcome.eval_verdicts,
                    dag: Some(&outcome.dag),
                    pipeline_sha256: outcome.pipeline_sha256.as_deref(),
                    head_sha: options.head_sha.as_deref(),
                    best_effort: false,
                })
                .await;
        }
    }

    fn evaluate_patch_with_options(
        &self,
        is_agent: bool,
        touched_paths: &[String],
        unified_diff: &str,
        policy_files: &[PolicyFileDelta],
        ws_root: &Path,
        options: &TrustedExecutionOptions,
    ) -> PolicyEvaluation {
        let mut policy_eval =
            self.policy
                .evaluate_patch(is_agent, touched_paths, unified_diff, policy_files);
        let touched_pipeline_in_diff = touched_paths.iter().any(|p| path_touches_sumex_dir(p));
        let disk_pipeline_differs =
            options
                .trusted_pipeline_ts
                .as_deref()
                .is_some_and(|trusted_ts| {
                    let p = ws_root.join(".sumex").join("pipeline.ts");
                    match std::fs::symlink_metadata(&p) {
                        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => true,
                        Ok(_) => std::fs::read_to_string(&p).ok().as_deref() != Some(trusted_ts),
                        Err(_) => true,
                    }
                });
        let fork_touched_pipeline = touched_pipeline_in_diff || disk_pipeline_differs;
        if options.force_high_risk_isolation {
            policy_eval.risk_level = sumex_policy::RiskLevel::High;
            if policy_eval.decision == PolicyDecision::AutoMerge {
                policy_eval.decision = PolicyDecision::HumanReviewRequired;
            }
            if !policy_eval
                .violations
                .iter()
                .any(|v| v == "UNTRUSTED_PR_REQUIRES_REVIEW")
            {
                policy_eval
                    .violations
                    .push("UNTRUSTED_PR_REQUIRES_REVIEW".to_string());
            }
            if fork_touched_pipeline
                && !policy_eval
                    .violations
                    .iter()
                    .any(|v| v == "UNTRUSTED_FORK_PR_PIPELINE_PINNED")
            {
                policy_eval
                    .violations
                    .push("UNTRUSTED_FORK_PR_PIPELINE_PINNED".to_string());
            }
        }
        if !options.extra_policy_violations.is_empty() {
            for v in &options.extra_policy_violations {
                if !policy_eval.violations.iter().any(|existing| existing == v) {
                    policy_eval.violations.push(v.clone());
                }
            }
            policy_eval.risk_level = sumex_policy::RiskLevel::High;
            if policy_eval.decision == PolicyDecision::AutoMerge {
                policy_eval.decision = PolicyDecision::HumanReviewRequired;
            }
        }
        policy_eval
    }

    fn reject_and_cleanup_queue_entry(
        &self,
        run_id: &str,
        lane_key: &(String, String),
        expected_epoch: Option<u64>,
        queued_in_mq: &mut bool,
    ) {
        self.merge_coordinator.unregister_waiter(run_id);
        if !*queued_in_mq {
            return;
        }
        let (report, lane_has_more) = {
            let mut mq = self
                .merge_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let report = mq.report_outcome_for_epoch(run_id, expected_epoch, false);
            let has_more = lane_has_pending_entries(&mq, lane_key);
            (report, has_more)
        };
        let _ = self.merge_coordinator.take_entry(run_id);
        self.merge_coordinator
            .clear_lane_if_empty(lane_key, lane_has_more);
        if report.accepted {
            self.merge_coordinator
                .cancel_invalidated(&report.invalidated_patch_ids);
        } else {
            self.merge_coordinator.notify_waiters();
        }
        *queued_in_mq = false;
    }

    async fn abort_queued_wait(&self, input: AbortQueuedWaitInput<'_>) -> anyhow::Error {
        let AbortQueuedWaitInput {
            outcome,
            cancel_reason,
            wait_timeout,
            run_id,
            lane_key,
            queued_in_mq,
            sub,
            tx,
            observer,
            t0,
            policy_eval,
        } = input;
        let (final_state, err) = match outcome {
            QueueWaitOutcome::TimedOut => (
                "FAILED",
                anyhow::anyhow!(
                    "speculative merge queue wait timed out after {}ms",
                    wait_timeout.as_millis()
                ),
            ),
            QueueWaitOutcome::Cancelled | QueueWaitOutcome::Notified => (
                "CANCELLED",
                anyhow::Error::new(RunCancelledError {
                    reason: cancel_reason.to_string(),
                }),
            ),
        };
        self.reject_and_cleanup_queue_entry(run_id, lane_key, None, queued_in_mq);
        let _ = self
            .finalize_terminal_run(TerminalRunInput {
                run_id,
                sub,
                tx,
                observer,
                virtual_tree_hash: "",
                final_state,
                patch_to_feedback_ms: t0.elapsed().as_millis() as u64,
                policy_eval,
                steps: vec![],
                diagnostics: vec![],
                eval_verdicts: vec![],
                dag: None,
                pipeline_sha256: None,
                head_sha: None,
                best_effort: true,
            })
            .await;
        err
    }

    async fn execute_promoted_merges(
        &self,
        lane_key: &(String, String),
        promoted: &[(QueuedPatch, MergeEntryMeta)],
        virtual_tree_hash: &str,
        actor: &AuditActor,
    ) -> (
        Vec<PromotedLayer>,
        Vec<String>,
        Option<String>,
        Vec<(String, MergeExecutionStatus)>,
    ) {
        let layers: Vec<PolicyStackLayer<'_>> = promoted
            .iter()
            .map(|(p, m)| PolicyStackLayer {
                is_agent: m.is_agent,
                touched_paths: &m.touched_paths,
                unified_diff: &p.unified_diff,
                file_deltas: &m.policy_files,
            })
            .collect();
        let combined_policy = evaluate_combined_stack_policy(&self.policy, &layers);
        let any_force_high_risk = promoted.iter().any(|(_, m)| m.force_high_risk_isolation);
        let mut current_base = self
            .merge_coordinator
            .lane_head_oid(lane_key)
            .or_else(|| promoted.first().map(|(p, _)| p.base_commit.clone()))
            .unwrap_or_default();
        let mut advanced_oid: Option<String> = None;
        let mut merged_layers = Vec::with_capacity(promoted.len());
        let mut unmerged_ids = Vec::new();
        let mut outcomes = Vec::with_capacity(promoted.len());

        for (idx, (patch, meta)) in promoted.iter().enumerate() {
            let receipt = if let Some(gated) = merge_gate_receipt(
                &meta.individual_policy,
                &combined_policy,
                any_force_high_risk,
            ) {
                gated
            } else {
                let req = MergeCommitRequest {
                    patch_id: patch.patch_id.clone(),
                    repo_id: patch.repo_id.clone(),
                    base_commit: current_base.clone(),
                    base_repo: meta.base_repo.clone(),
                    unified_diff: patch.unified_diff.clone(),
                    extra_files: patch.extra_files.clone(),
                    apply_unified_diff: meta.apply_unified_diff,
                    target_branch: self.merge_queue_config.auto_merge_branch.clone(),
                    pr_number: meta.pr_number,
                    head_sha: meta.head_sha.clone(),
                    virtual_tree_hash: virtual_tree_hash.to_string(),
                };
                self.merge_executor.execute_merge(&req).await
            };

            outcomes.push((patch.patch_id.clone(), receipt.status));
            if receipt.status == MergeExecutionStatus::Merged {
                if let Some(ref oid) = receipt.commit_oid {
                    current_base = oid.clone();
                    advanced_oid = Some(oid.clone());
                }
                merged_layers.push(promoted_layer_from_meta(patch, meta));
            } else {
                unmerged_ids.push(patch.patch_id.clone());
            }

            let audit_state = match receipt.status {
                MergeExecutionStatus::Merged => "AUTO_MERGED",
                MergeExecutionStatus::HeldForReview => "MERGE_HELD_FOR_REVIEW",
                MergeExecutionStatus::Blocked => "MERGE_BLOCKED",
                MergeExecutionStatus::Failed => "MERGE_FAILED",
                MergeExecutionStatus::Disabled => "MERGE_DISABLED",
            };
            let _ = self
                .append_audit_record(AuditRecord {
                    timestamp_unix_ms: unix_now_ms(),
                    actor: actor.clone(),
                    run_id: patch.patch_id.clone(),
                    repo_id: patch.repo_id.clone(),
                    base_commit: patch.base_commit.clone(),
                    virtual_tree_hash: virtual_tree_hash.to_string(),
                    run_state: audit_state.to_string(),
                    policy_decision: format!("{:?}", combined_policy.decision).to_uppercase(),
                    risk_level: format!("{:?}", combined_policy.risk_level).to_uppercase(),
                    provenance_cas_hash: receipt.commit_oid.clone().unwrap_or_default(),
                })
                .await;
            if receipt.status == MergeExecutionStatus::Failed {
                warn!(
                    patch_id = %patch.patch_id,
                    repo_id = %patch.repo_id,
                    message = %receipt.message,
                    "auto-merge execution failed; stopping cascade"
                );
                for (skipped, _) in promoted.get(idx.saturating_add(1)..).unwrap_or_default() {
                    unmerged_ids.push(skipped.patch_id.clone());
                    outcomes.push((skipped.patch_id.clone(), MergeExecutionStatus::Failed));
                }
                break;
            }
        }
        (merged_layers, unmerged_ids, advanced_oid, outcomes)
    }

    async fn execute_single_non_queued(
        &self,
        tx: &broadcast::Sender<pb::RunEvent>,
        input: SingleRunInput,
    ) -> Result<RunResult> {
        let SingleRunInput {
            run_id,
            sub,
            options,
            observer,
            ws,
            policy_eval,
            t0,
        } = input;
        emit_run_event(
            tx,
            observer.as_ref(),
            pb::RunEvent {
                run_id: run_id.clone(),
                timestamp_unix_ms: unix_now_ms(),
                payload: Some(pb::run_event::Payload::PolicyEvaluated(
                    pb::PolicyEvaluatedEvent {
                        policy: Some(policy_to_pb(&policy_eval)),
                    },
                )),
            },
        );
        let cancel_rx = options.cancel_rx.clone();
        match self
            .run_dag_and_evals(DagRunInput {
                run_id: &run_id,
                tx,
                sub: &sub,
                options: &options,
                observer: observer.as_ref(),
                ws: &ws,
                policy_eval: &policy_eval,
                cancel_rx_run: cancel_rx,
            })
            .await
        {
            Ok(outcome) => {
                let final_state = if outcome.any_failed {
                    "FAILED"
                } else {
                    "PASSED"
                };
                self.finalize_terminal_run_with_signing(
                    TerminalRunInput {
                        run_id: &run_id,
                        sub: &sub,
                        tx,
                        observer: observer.as_ref(),
                        virtual_tree_hash: &ws.virtual_tree_hash,
                        final_state,
                        patch_to_feedback_ms: t0.elapsed().as_millis() as u64,
                        policy_eval,
                        steps: outcome.step_results,
                        diagnostics: outcome.diagnostics,
                        eval_verdicts: outcome.eval_verdicts,
                        dag: Some(&outcome.dag),
                        pipeline_sha256: outcome.pipeline_sha256.as_deref(),
                        head_sha: options.head_sha.as_deref(),
                        best_effort: false,
                    },
                    options.allow_provenance_signing,
                    options.force_high_risk_isolation,
                )
                .await
            }
            Err(wave_err) => {
                let term_state = if is_run_cancelled_error(&wave_err.err) {
                    "CANCELLED"
                } else {
                    "FAILED"
                };
                let _ = self
                    .finalize_terminal_run(TerminalRunInput {
                        run_id: &run_id,
                        sub: &sub,
                        tx,
                        observer: observer.as_ref(),
                        virtual_tree_hash: &ws.virtual_tree_hash,
                        final_state: term_state,
                        patch_to_feedback_ms: t0.elapsed().as_millis() as u64,
                        policy_eval,
                        steps: wave_err.step_results,
                        diagnostics: wave_err.diagnostics,
                        eval_verdicts: vec![],
                        dag: wave_err.dag.as_deref(),
                        pipeline_sha256: None,
                        head_sha: options.head_sha.as_deref(),
                        best_effort: true,
                    })
                    .await;
                drop(ws);
                Err(wave_err.err)
            }
        }
    }

    async fn finalize_terminal_run(&self, input: TerminalRunInput<'_>) -> Result<RunResult> {
        self.finalize_terminal_run_with_signing(input, false, false)
            .await
    }

    async fn finalize_terminal_run_with_signing(
        &self,
        input: TerminalRunInput<'_>,
        allow_provenance_signing: bool,
        force_high_risk_isolation: bool,
    ) -> Result<RunResult> {
        let TerminalRunInput {
            run_id,
            sub,
            tx,
            observer,
            virtual_tree_hash,
            final_state,
            patch_to_feedback_ms,
            policy_eval,
            steps,
            diagnostics,
            eval_verdicts,
            dag,
            pipeline_sha256,
            head_sha,
            best_effort,
        } = input;
        let prov_res = self
            .emit_provenance_and_audit(ProvenanceAuditInput {
                run_id,
                sub,
                virtual_tree_hash,
                run_state: final_state,
                policy_eval: &policy_eval,
                steps: &steps,
                dag,
                pipeline_sha256,
                head_sha,
                allow_provenance_signing,
                force_high_risk_isolation,
            })
            .await;
        let (provenance_cas_hash, provenance_bundle_cas_hash) =
            apply_best_effort(best_effort, prov_res)?.unwrap_or_default();
        let result = RunResult {
            run_id: run_id.to_string(),
            repo_id: sub.repo_id.clone(),
            base_commit: sub.base_commit.clone(),
            virtual_tree_hash: virtual_tree_hash.to_string(),
            state: final_state.to_string(),
            patch_to_feedback_ms,
            policy: policy_eval,
            steps,
            diagnostics,
            eval_verdicts,
            provenance_cas_hash: provenance_cas_hash.clone(),
            provenance_bundle_cas_hash,
        };
        let persist_res = self.record_and_persist_run(&result, &sub.actor, dag).await;
        let _ = apply_best_effort(best_effort, persist_res)?;
        emit_run_event(tx, observer, run_result_to_completed_event(&result));
        if matches!(final_state, "PASSED" | "FAILED") {
            info!(
                run_id = %result.run_id,
                state = %result.state,
                patch_to_feedback_ms = result.patch_to_feedback_ms,
                provenance = %result.provenance_cas_hash,
                "completed speculative patch run"
            );
        }
        Ok(result)
    }

    async fn run_dag_and_evals(
        &self,
        input: DagRunInput<'_>,
    ) -> std::result::Result<DagExecutionOutcome, WaveFailure> {
        let lease_guard = RunLeaseScopeGuard::new(self.k8s_pool_b.clone(), input.run_id);
        let res = self.run_dag_and_evals_inner(input).await;
        lease_guard.release().await;
        res
    }

    async fn run_dag_and_evals_inner(
        &self,
        input: DagRunInput<'_>,
    ) -> std::result::Result<DagExecutionOutcome, WaveFailure> {
        let DagRunInput {
            run_id,
            tx,
            sub,
            options,
            observer,
            ws,
            policy_eval,
            mut cancel_rx_run,
        } = input;
        // 2. Load and evaluate `.sumex/pipeline.ts` via oxc + rquickjs sandbox
        let mut pinned_pipeline_written = false;
        let ts_source = if let Some(ref trusted_ts) = options.trusted_pipeline_ts {
            overwrite_trusted_pipeline_ts(&ws.root, trusted_ts).map_err(|err| WaveFailure {
                err,
                step_results: vec![],
                diagnostics: vec![],
                dag: None,
            })?;
            pinned_pipeline_written = true;
            trusted_ts.clone()
        } else if options.force_high_risk_isolation {
            return Err(WaveFailure {
                err: anyhow::anyhow!(
                    "missing trusted .sumex/pipeline.ts on base commit for untrusted PR"
                ),
                step_results: vec![],
                diagnostics: vec![],
                dag: None,
            });
        } else {
            read_confined_pipeline_ts(&ws.root).map_err(|err| WaveFailure {
                err,
                step_results: vec![],
                diagnostics: vec![],
                dag: None,
            })?
        };
        let pipeline_sha256 = Some(sumex_core::cas::sha256_hex(ts_source.as_bytes()));

        let dag = self
            .evaluate_pipeline_ts_offloaded(ts_source)
            .await
            .map_err(|err| WaveFailure {
                err,
                step_results: vec![],
                diagnostics: vec![],
                dag: None,
            })?;
        for target in &sub.target_steps {
            let known =
                dag.step_by_id(target).is_some() || dag.evals.iter().any(|e| &e.id == target);
            if !known {
                return Err(WaveFailure {
                    err: anyhow::anyhow!("unknown target step or eval '{target}'"),
                    step_results: vec![],
                    diagnostics: vec![],
                    dag: Some(Box::new(dag)),
                });
            }
        }
        let (waves, effective_target_steps) =
            resolve_target_execution_plan(&dag, &sub.stages, &sub.target_steps).map_err(|e| {
                WaveFailure {
                    err: anyhow::Error::from(e),
                    step_results: vec![],
                    diagnostics: vec![],
                    dag: Some(Box::new(dag.clone())),
                }
            })?;

        let mut step_results = Vec::new();
        let mut all_diagnostics = Vec::new();
        let mut any_failed = false;
        let mut file_index = if pinned_pipeline_written {
            let mut idx = ws.initial_index.clone();
            let ws_root = ws.root.clone();
            tokio::task::spawn_blocking(move || {
                idx.refresh_paths(&ws_root, &[".sumex/pipeline.ts".to_string()])?;
                Ok::<_, std::io::Error>(idx)
            })
            .await
            .context("workspace index refresh task panicked")
            .map_err(|err| WaveFailure {
                err,
                step_results: vec![],
                diagnostics: vec![],
                dag: Some(Box::new(dag.clone())),
            })?
            .map_err(|e| WaveFailure {
                err: anyhow::Error::from(e),
                step_results: vec![],
                diagnostics: vec![],
                dag: Some(Box::new(dag.clone())),
            })?
        } else {
            ws.initial_index.clone()
        };
        let mut wave_dirty_paths: Vec<String> = Vec::new();
        let mut wave_requires_full_scan = false;
        let mut passed_steps = std::collections::HashSet::<String>::new();
        let force_high_risk_isolation = options.force_high_risk_isolation;
        let authoritative_trunk_push = options.authoritative_trunk_push;
        let dispatch_risk_level = policy_eval.risk_level.as_str().to_string();
        let allow_warm_trunk_routing = compute_allow_warm_trunk_routing(
            policy_eval,
            authoritative_trunk_push,
            sub.preapplied_diff,
            sub.extra_files.is_empty(),
            force_high_risk_isolation,
        );
        let action_platform = resolve_action_platform();
        let step_pr_key = options
            .pr_key
            .clone()
            .or_else(|| sub.actor.session_id.clone())
            .unwrap_or_else(|| run_id.to_string());
        let any_step_requests_diff = dag.steps.iter().any(|s| {
            s.env_allowlist
                .iter()
                .any(|k| k == sumex_runner::STEP_DIFF_ENV_VAR)
        });
        let (step_diff, step_diff_sha256) = if any_step_requests_diff {
            let composed = compose_step_unified_diff(
                &sub.unified_diff,
                &sub.extra_files,
                sumex_runner::MAX_STEP_DIFF_BYTES,
            )
            .map(Arc::new);
            let digest = composed
                .as_deref()
                .map(|d| sumex_core::cas::sha256_hex(d.as_bytes()));
            (composed, digest)
        } else {
            (None, None)
        };
        let step_duration_estimates = self
            .cas
            .recent_step_durations_ms(&sub.repo_id, 20)
            .await
            .unwrap_or_default();
        let run_id = run_id.to_string();
        let observer_owned = observer.cloned();

        let mut scheduler = DagReadyQueue::from_planned_waves(
            &waves,
            &effective_target_steps,
            &dag,
            &step_duration_estimates,
        );
        let mutant_cache_seed = if scheduler
            .any_selected_requests_env(&dag, sumex_runner::STEP_MUTANT_CACHE_SEED_ENV_VAR)
        {
            let rows = self
                .cas
                .list_mutant_outcomes_for_repo(&sub.repo_id, 10_000)
                .await
                .unwrap_or_default();
            let encoded =
                encode_mutant_cache_seed(&rows, sumex_runner::MAX_MUTANT_CACHE_SEED_BYTES);
            Some(Arc::new(encoded))
        } else {
            None
        };
        let (failure_cancel_tx, failure_cancel_rx) = tokio::sync::watch::channel(false);
        let mut pending_mutant_updates: Vec<Vec<u8>> = Vec::new();
        let mut in_flight = tokio::task::JoinSet::new();
        let mut runner_err: Option<anyhow::Error> = None;
        let observer = &observer_owned;
        let options = cancel_rx_run.clone();

        'dag_loop: loop {
            if !any_failed {
                loop {
                    if cancel_rx_run.as_ref().is_some_and(|rx| *rx.borrow()) {
                        runner_err = Some(anyhow::Error::new(RunCancelledError {
                            reason: "run superseded before starting next ready step".to_string(),
                        }));
                        break 'dag_loop;
                    }
                    if should_defer_full_scan_until_in_flight_drains(
                        wave_requires_full_scan,
                        self.runner.isolates_workspace(),
                        !in_flight.is_empty(),
                    ) {
                        break;
                    }
                    let batch = scheduler.take_ready_batch();
                    if batch.is_empty() {
                        break;
                    }
                    match classify_wave_index_action(wave_requires_full_scan, &wave_dirty_paths) {
                        WaveIndexAction::FullScan => {
                            let ws_root = ws.root.clone();
                            let scan_res = tokio::task::spawn_blocking(move || {
                                sumex_core::WorkspaceFileIndex::scan(&ws_root)
                            })
                            .await
                            .context("workspace index scan task panicked");
                            match scan_res {
                                Ok(Ok(idx)) => {
                                    file_index = idx;
                                    wave_requires_full_scan = false;
                                    wave_dirty_paths.clear();
                                }
                                Ok(Err(e)) => {
                                    runner_err = Some(anyhow::Error::from(e));
                                    break 'dag_loop;
                                }
                                Err(err) => {
                                    runner_err = Some(err);
                                    break 'dag_loop;
                                }
                            }
                        }
                        WaveIndexAction::IncrementalRefresh => {
                            let mut dirty = std::mem::take(&mut wave_dirty_paths);
                            dirty.sort();
                            dirty.dedup();
                            let mut idx = file_index;
                            let ws_root = ws.root.clone();
                            let refresh_res = tokio::task::spawn_blocking(move || {
                                idx.refresh_paths(&ws_root, &dirty)?;
                                Ok::<_, std::io::Error>(idx)
                            })
                            .await
                            .context("workspace index refresh task panicked");
                            match refresh_res {
                                Ok(Ok(idx)) => {
                                    file_index = idx;
                                }
                                Ok(Err(e)) => {
                                    runner_err = Some(anyhow::Error::from(e));
                                    break 'dag_loop;
                                }
                                Err(err) => {
                                    runner_err = Some(err);
                                    break 'dag_loop;
                                }
                            }
                        }
                        WaveIndexAction::Reuse => {}
                    }
                    for step_id in batch {
                        let Some(step) = dag.step_by_id(&step_id).cloned() else {
                            runner_err = Some(anyhow::anyhow!(
                                "ready-queue scheduler yielded unknown step '{step_id}'"
                            ));
                            break 'dag_loop;
                        };
                        let upstream_inputs = dag.upstream_interface_inputs(&step.id);
                        let step_allows_diff = step
                            .env_allowlist
                            .iter()
                            .any(|k| k == sumex_runner::STEP_DIFF_ENV_VAR);
                        let step_allows_mutant_seed = step
                            .env_allowlist
                            .iter()
                            .any(|k| k == sumex_runner::STEP_MUTANT_CACHE_SEED_ENV_VAR);
                        let (mut resolved_env, static_env) =
                            sumex_runner::resolve_action_env(&step);
                        if step_allows_diff {
                            let diff_key_val =
                                step_diff_sha256.as_ref().map(|h| format!("sha256:{h}"));
                            for (k, v) in &mut resolved_env {
                                if k == sumex_runner::STEP_DIFF_ENV_VAR {
                                    *v = diff_key_val.clone();
                                }
                            }
                        }
                        let key_inputs = sumex_core::ActionKeyInputs {
                            repo_id: &sub.repo_id,
                            step_id: &step.id,
                            command: &step.command,
                            commands: &step.commands,
                            workdir: &step.workdir,
                            self_inputs: &step.inputs,
                            upstream_inputs: &upstream_inputs,
                            outputs: &step.outputs,
                            env_vars: &resolved_env,
                            static_env: &static_env,
                            distiller: step.distiller.as_str(),
                            isolation: step.isolation.as_str(),
                            runner_backend: self.runner.backend_name(),
                            platform: &action_platform,
                            services: &step.services,
                        };
                        let action_key = match file_index.compute_scoped_action_key(&key_inputs) {
                            Ok(k) => k,
                            Err(e) => {
                                runner_err = Some(anyhow::Error::from(e));
                                break 'dag_loop;
                            }
                        };
                        let all_deps_passed = !step.depends_on.is_empty()
                            && dag
                                .transitive_dependencies(&step.id)
                                .iter()
                                .all(|dep| passed_steps.contains(dep));
                        let ast_action_key = if should_compute_ast_action_key(
                            &step.cache_policy,
                            step.ast_early_cutoff.enabled,
                            all_deps_passed,
                        ) {
                            let mut idx = file_index;
                            let ws_root_ast = ws.root.clone();
                            let repo_id_ast = sub.repo_id.clone();
                            let step_ast = step.clone();
                            let upstream_ast = upstream_inputs.clone();
                            let resolved_env_ast = resolved_env.clone();
                            let static_env_ast = static_env.clone();
                            let backend_ast = self.runner.backend_name();
                            let platform_ast = action_platform.clone();
                            let ast_res = tokio::task::spawn_blocking(move || {
                                let inputs_ast = sumex_core::ActionKeyInputs {
                                    repo_id: &repo_id_ast,
                                    step_id: &step_ast.id,
                                    command: &step_ast.command,
                                    commands: &step_ast.commands,
                                    workdir: &step_ast.workdir,
                                    self_inputs: &step_ast.inputs,
                                    upstream_inputs: &upstream_ast,
                                    outputs: &step_ast.outputs,
                                    env_vars: &resolved_env_ast,
                                    static_env: &static_env_ast,
                                    distiller: step_ast.distiller.as_str(),
                                    isolation: step_ast.isolation.as_str(),
                                    runner_backend: backend_ast,
                                    platform: &platform_ast,
                                    services: &step_ast.services,
                                };
                                let key_res = idx.compute_ast_action_key(
                                    &ws_root_ast,
                                    &inputs_ast,
                                    &step_ast.ast_early_cutoff.languages,
                                );
                                (idx, key_res)
                            })
                            .await
                            .context("AST action key task panicked");
                            match ast_res {
                                Ok((idx, Ok(key_opt))) => {
                                    file_index = idx;
                                    key_opt
                                }
                                Ok((_idx, Err(e))) => {
                                    runner_err = Some(anyhow::Error::from(e));
                                    break 'dag_loop;
                                }
                                Err(err) => {
                                    runner_err = Some(err);
                                    break 'dag_loop;
                                }
                            }
                        } else {
                            None
                        };

                        // Check CAS Action Cache (Exact match first, then sound upstream-interface AST Early Cutoff).
                        // Only cache/replay passing (exit_code == 0) outcomes so transient or pre-fix failures
                        // cannot poison subsequent runs across identical step inputs.
                        if step.cache_policy != CachePolicy::Disabled {
                            let cached_hit = match self.cas.get_action_cache(&action_key).await {
                                Ok(Some(c)) if c.exit_code == 0 => Some((c, "EXACT_CAS")),
                                Ok(_) => {
                                    if let Some(ref ast_key) = ast_action_key {
                                        match self.cas.get_action_cache(ast_key).await {
                                            Ok(opt) => opt
                                                .filter(|c| c.exit_code == 0)
                                                .map(|c| (c, "AST_EARLY_CUTOFF")),
                                            Err(err) => {
                                                runner_err = Some(err);
                                                break 'dag_loop;
                                            }
                                        }
                                    } else {
                                        None
                                    }
                                }
                                Err(err) => {
                                    runner_err = Some(err);
                                    break 'dag_loop;
                                }
                            };

                            if let Some((cached, hit_kind)) = cached_hit {
                                let restored = match restore_cached_outputs(
                                    &self.cas,
                                    &ws.root,
                                    &cached.outputs,
                                )
                                .await
                                {
                                    Ok(ok) => ok,
                                    Err(err) => {
                                        runner_err = Some(err);
                                        break 'dag_loop;
                                    }
                                };
                                if restored {
                                    wave_dirty_paths
                                        .extend(cached.outputs.iter().map(|o| o.path.clone()));
                                    passed_steps.insert(step.id.clone());
                                    let output_digests = cached
                                        .outputs
                                        .iter()
                                        .map(|o| SlsaArtifactDigest {
                                            name: format!("step/{}/{}", step.id, o.path),
                                            sha256: o.cas_hash.clone(),
                                        })
                                        .collect();
                                    let summary = RunStepResult {
                                        step_id: step.id.clone(),
                                        state: "PASSED".to_string(),
                                        cache_hit: hit_kind.to_string(),
                                        duration_ms: 0,
                                        exit_code: cached.exit_code,
                                        flaky_detected: false,
                                        raw_log_cas_hash: cached.raw_log_cas_hash.clone(),
                                        runner_backend: "cas_cache".to_string(),
                                        vm_boot_ms: 0,
                                        worker_id: None,
                                        l1_cache_hits: 0,
                                        blobs_fetched: 0,
                                        output_digests,
                                        advisory: !step.blocking,
                                        queue_wait_ms: 0,
                                    };
                                    if let Some(dj) = &cached.distilled_json
                                        && let Ok(diag) =
                                            serde_json::from_str::<DistilledDiagnostics>(dj)
                                    {
                                        emit_run_event(
                                            tx,
                                            observer.as_ref(),
                                            pb::RunEvent {
                                                run_id: run_id.clone(),
                                                timestamp_unix_ms: unix_now_ms(),
                                                payload: Some(
                                                    pb::run_event::Payload::DiagnosticsReady(
                                                        pb::DiagnosticsReadyEvent {
                                                            step_id: step.id.clone(),
                                                            distilled_json: dj.clone(),
                                                            compression_ratio: diag
                                                                .compression
                                                                .compression_ratio,
                                                        },
                                                    ),
                                                ),
                                            },
                                        );
                                        all_diagnostics.push(diag);
                                    }
                                    emit_run_event(
                                        tx,
                                        observer.as_ref(),
                                        pb::RunEvent {
                                            run_id: run_id.clone(),
                                            timestamp_unix_ms: unix_now_ms(),
                                            payload: Some(pb::run_event::Payload::StepFinished(
                                                pb::StepFinishedEvent {
                                                    summary: Some(step_to_pb(&summary)),
                                                },
                                            )),
                                        },
                                    );
                                    step_results.push(summary);
                                    scheduler.on_step_passed(
                                        &step.id,
                                        &dag,
                                        &step_duration_estimates,
                                    );
                                    continue;
                                }
                            }
                        }

                        // Cache miss -> run in parallel within the wave
                        let runner = self.runner.clone();
                        let cas = self.cas.clone();
                        let secrets = self.secrets.clone();
                        let runtime_secrets = self.runtime_secrets.clone();
                        let step_queue = self.step_queue.clone();
                        let metrics_step = self.metrics.clone();
                        let gc_watermark_step = Arc::clone(&self.gc_watermark);
                        let cancel_rx_step = options.clone();
                        let repo_id_step = sub.repo_id.clone();
                        let pr_key_step = step_pr_key.clone();
                        let effective_concurrency_group =
                            step.effective_concurrency_group().map(ToString::to_string);
                        let pipeline_group_limit =
                            step.effective_concurrency_limit(&dag.concurrency_limits);
                        let ws_root = ws.root.clone();
                        let run_id_c = run_id.clone();
                        let tx_c = tx.clone();
                        let observer_c = observer.clone();
                        let allow_cache_write = !force_high_risk_isolation;
                        let allow_compiler_cache_write = compute_allow_compiler_cache_write(
                            force_high_risk_isolation,
                            policy_eval,
                            &step,
                        );
                        let hydrate_cargo_target_seed = compute_hydrate_cargo_target_seed(
                            allow_compiler_cache_write,
                            authoritative_trunk_push,
                            sub.preapplied_diff,
                            sub.extra_files.is_empty(),
                            &sub.stages,
                            &step,
                        );
                        let dispatch_ctx = StepDispatchContext {
                            run_id: Some(run_id.clone()),
                            repo_id: sub.repo_id.clone(),
                            risk_level: dispatch_risk_level.clone(),
                            require_ephemeral_vm: force_high_risk_isolation,
                            file_hashes: file_index.files().clone(),
                            symlinks: file_index.symlinks().clone(),
                            upstream_inputs: upstream_inputs.clone(),
                            step_diff: if step_allows_diff {
                                step_diff.clone()
                            } else {
                                None
                            },
                            mutant_cache_seed: if step_allows_mutant_seed {
                                mutant_cache_seed.clone()
                            } else {
                                None
                            },
                            allow_compiler_cache_write,
                            hydrate_cargo_target_seed,
                            allow_warm_trunk_routing,
                            on_claimed: None,
                            concurrency_gate: None,
                        };
                        let wave_fail_rx_step = step
                            .cancel_on_wave_failure
                            .then(|| failure_cancel_rx.clone());

                        in_flight.spawn(async move {
                    let step_spawned_at = Instant::now();
                    let step_is_advisory = !step.blocking;
                    let concurrency_wait_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
                    let prior_attempt_queue_wait_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
                    let current_attempt_queue_wait_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
                    let claimed_queue_wait_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
                    let last_emitted_claim: Arc<std::sync::Mutex<Option<(String, String, u64)>>> =
                        Arc::new(std::sync::Mutex::new(None));

                    let use_deferred_gate = effective_concurrency_group.is_some()
                        && runner.supports_deferred_concurrency_gate();
                    let deferred_gate: Option<Arc<EngineConcurrencyGate>> =
                        if use_deferred_gate && let Some(ref group) = effective_concurrency_group {
                            Some(Arc::new(EngineConcurrencyGate {
                                step_queue: step_queue.clone(),
                                run_id: run_id_c.clone(),
                                repo_id: repo_id_step.clone(),
                                pr_key: pr_key_step.clone(),
                                step_id: step.id.clone(),
                                group: group.clone(),
                                pipeline_limit: pipeline_group_limit,
                                cancel_rx: cancel_rx_step.clone(),
                                wave_fail_rx: wave_fail_rx_step.clone(),
                                tx: tx_c.clone(),
                                observer: observer_c.clone(),
                                metrics: metrics_step.clone(),
                                concurrency_wait_ms: Arc::clone(&concurrency_wait_ms),
                                outcome: Arc::new(std::sync::Mutex::new(None)),
                            }))
                        } else {
                            None
                        };

                    let _concurrency_permit = if !use_deferred_gate
                        && let Some(ref group) = effective_concurrency_group
                    {
                        let tx_q = tx_c.clone();
                        let obs_q = observer_c.clone();
                        let run_id_q = run_id_c.clone();
                        let mut wave_fail_q = wave_fail_rx_step.clone();
                        let on_queued = |info: crate::engine::StepQueuedInfo| {
                            emit_run_event(
                                &tx_q,
                                obs_q.as_ref(),
                                pb::RunEvent {
                                    run_id: run_id_q.clone(),
                                    timestamp_unix_ms: unix_now_ms(),
                                    payload: Some(pb::run_event::Payload::StepQueued(
                                        pb::StepQueuedEvent {
                                            step_id: info.step_id,
                                            concurrency_group: info.group,
                                            queue_position: info.queue_position,
                                            reason: info.reason,
                                        },
                                    )),
                                },
                            );
                        };
                        let acquire_fut = step_queue.acquire(
                            StepQueueRequest {
                                run_id: run_id_c.clone(),
                                repo_id: repo_id_step,
                                pr_key: pr_key_step,
                                step_id: step.id.clone(),
                                group: group.clone(),
                                pipeline_limit: pipeline_group_limit,
                                queue_timeout: None,
                            },
                            cancel_rx_step.clone(),
                            &on_queued,
                        );
                        let permit = tokio::select! {
                            biased;
                            () = wait_for_shutdown(&mut wave_fail_q) => {
                                return Ok(emit_wave_cancelled_step(WaveCancelNotice {
                                    cas: &cas,
                                    tx: &tx_c,
                                    observer: observer_c.as_ref(),
                                    run_id: &run_id_c,
                                    step_id: &step.id,
                                    runner_backend: runner.backend_name(),
                                    duration_ms: step_spawned_at.elapsed().as_millis() as u64,
                                    advisory: step_is_advisory,
                                }).await);
                            }
                            res = acquire_fut => res?,
                        };
                        let waited = permit.waited_ms();
                        metrics_step.record_queue_wait_ms(waited);
                        concurrency_wait_ms.store(waited, std::sync::atomic::Ordering::SeqCst);
                        Some(permit)
                    } else {
                        None
                    };

                    if cancel_rx_step.as_ref().is_some_and(|rx| *rx.borrow()) {
                        return Err(anyhow::Error::new(RunCancelledError {
                            reason: format!("run cancelled before starting step '{}'", step.id),
                        }));
                    }
                    if wave_fail_rx_step.as_ref().is_some_and(|rx| *rx.borrow()) {
                        return Ok(emit_wave_cancelled_step(WaveCancelNotice {
                            cas: &cas,
                            tx: &tx_c,
                            observer: observer_c.as_ref(),
                            run_id: &run_id_c,
                            step_id: &step.id,
                            runner_backend: runner.backend_name(),
                            duration_ms: step_spawned_at.elapsed().as_millis() as u64,
                            advisory: step_is_advisory,
                        }).await);
                    }

                    let mut dispatch_ctx = dispatch_ctx;
                    if let Some(ref gate) = deferred_gate {
                        dispatch_ctx.concurrency_gate = Some(
                            sumex_runner::StepConcurrencyGateHandle::new(gate.clone()),
                        );
                    }
                    {
                        let concurrency_wait_cb = Arc::clone(&concurrency_wait_ms);
                        let prior_wait_cb = Arc::clone(&prior_attempt_queue_wait_ms);
                        let current_wait_cb = Arc::clone(&current_attempt_queue_wait_ms);
                        let claimed_wait_cb = Arc::clone(&claimed_queue_wait_ms);
                        let last_claim_cb = Arc::clone(&last_emitted_claim);
                        let tx_claim = tx_c.clone();
                        let obs_claim = observer_c.clone();
                        let run_id_claim = run_id_c.clone();
                        let step_id_claim = step.id.clone();
                        dispatch_ctx.on_claimed =
                            Some(sumex_runner::StepClaimCallback::new(move |info| {
                                current_wait_cb.store(
                                    info.queue_wait_ms,
                                    std::sync::atomic::Ordering::SeqCst,
                                );
                                let runner_wait_ms = prior_wait_cb
                                    .load(std::sync::atomic::Ordering::SeqCst)
                                    .saturating_add(info.queue_wait_ms);
                                let total_wait_ms = concurrency_wait_cb
                                    .load(std::sync::atomic::Ordering::SeqCst)
                                    .saturating_add(runner_wait_ms);
                                claimed_wait_cb
                                    .store(total_wait_ms, std::sync::atomic::Ordering::SeqCst);
                                let worker_id = info.worker_id.unwrap_or_default();
                                let should_emit = {
                                    let mut prev = last_claim_cb
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner());
                                    let emit = match prev.as_ref() {
                                        None => true,
                                        Some((prev_backend, prev_worker, prev_wait)) => {
                                            prev_backend != &info.runner_backend
                                                || prev_worker != &worker_id
                                                || total_wait_ms > *prev_wait
                                        }
                                    };
                                    if emit {
                                        *prev = Some((
                                            info.runner_backend.clone(),
                                            worker_id.clone(),
                                            total_wait_ms,
                                        ));
                                    }
                                    emit
                                };
                                if should_emit {
                                    emit_run_event(
                                        &tx_claim,
                                        obs_claim.as_ref(),
                                        pb::RunEvent {
                                            run_id: run_id_claim.clone(),
                                            timestamp_unix_ms: unix_now_ms(),
                                            payload: Some(pb::run_event::Payload::StepStarted(
                                                pb::StepStartedEvent {
                                                    step_id: step_id_claim.clone(),
                                                    runner_backend: info.runner_backend,
                                                    vm_boot_ms: info.vm_boot_ms,
                                                    worker_id,
                                                    queue_wait_ms: total_wait_ms,
                                                },
                                            )),
                                        },
                                    );
                                }
                            }));
                    }

                    let retry_enabled =
                        step.flakiness.retry_on_fail && step.flakiness.max_retries > 0;
                    let mut reexecutions: u8 = 0;
                    let mut flaky_detected = false;
                    let mut attempt_logs: Vec<(String, i32, Vec<u8>, Vec<u8>)> = Vec::new();
                    let (exec, clean_stdout, clean_stderr) = if retry_enabled {
                        enum IsolatedAttemptOutcome {
                            Completed(
                                Box<sumex_runner::StepExecutionOutput>,
                                Vec<sumex_core::patch::CollectedOutput>,
                            ),
                            WaveCancelled,
                        }
                        struct IsolatedAttemptCtx<'a> {
                            runner: &'a Arc<dyn SandboxRunner>,
                            ws_root: &'a Path,
                            step: &'a sumex_core::StepSpec,
                            dispatch_ctx: &'a StepDispatchContext,
                            deferred_gate: Option<&'a Arc<EngineConcurrencyGate>>,
                            cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
                            wave_fail_rx: Option<tokio::sync::watch::Receiver<bool>>,
                            secrets: &'a sumex_policy::SecretVault,
                            runtime_secrets: &'a std::sync::RwLock<sumex_policy::SecretVault>,
                        }
                        async fn run_isolated_attempt(
                            mut ctx: IsolatedAttemptCtx<'_>,
                        ) -> anyhow::Result<IsolatedAttemptOutcome> {
                            let overlay = if ctx.runner.isolates_workspace() {
                                None
                            } else {
                                let ws_buf = ctx.ws_root.to_path_buf();
                                Some(
                                    tokio::task::spawn_blocking(move || {
                                        sumex_runner::OverlayMount::mount_or_copy(&ws_buf)
                                    })
                                    .await
                                    .context("overlay mount task panicked")??,
                                )
                            };
                            let exec_root = overlay
                                .as_ref()
                                .map(|o| o.merged_dir.as_path())
                                .unwrap_or(ctx.ws_root);
                            let out = tokio::select! {
                                biased;
                                () = wait_for_shutdown(&mut ctx.cancel_rx) => {
                                    if let Some(ov) = overlay {
                                        let _ = ov.unmount_async().await;
                                    }
                                    return Err(anyhow::Error::new(RunCancelledError {
                                        reason: format!("run cancelled during step '{}'", ctx.step.id),
                                    }));
                                }
                                () = wait_for_shutdown(&mut ctx.wave_fail_rx) => {
                                    if let Some(ov) = overlay {
                                        let _ = ov.unmount_async().await;
                                    }
                                    return Ok(IsolatedAttemptOutcome::WaveCancelled);
                                }
                                res = ctx.runner.execute_step_with_context(exec_root, ctx.step, ctx.dispatch_ctx) => {
                                    match res {
                                        Ok(out) => out,
                                        Err(e) => {
                                            if let Some(ov) = overlay {
                                                let _ = ov.unmount_async().await;
                                            }
                                            if let Some(gate_out) = ctx
                                                .deferred_gate
                                                .and_then(|g| g.take_outcome())
                                            {
                                                match gate_out {
                                                    EngineGateOutcome::WaveCancelled => {
                                                        return Ok(
                                                            IsolatedAttemptOutcome::WaveCancelled,
                                                        );
                                                    }
                                                    EngineGateOutcome::Cancelled(reason) => {
                                                        return Err(anyhow::Error::new(
                                                            RunCancelledError { reason },
                                                        ));
                                                    }
                                                    EngineGateOutcome::QueueFull {
                                                        group,
                                                        max_depth,
                                                    } => {
                                                        return Err(anyhow::Error::new(
                                                            QueueFullError { group, max_depth },
                                                        ));
                                                    }
                                                }
                                            }
                                            return Err(anyhow::anyhow!(
                                                "{}",
                                                redact_str_dual(
                                                    ctx.secrets,
                                                    ctx.runtime_secrets,
                                                    &e.to_string()
                                                )
                                            ));
                                        }
                                    }
                                }
                            };
                            let collected = if out.exit_code == 0 && !ctx.step.outputs.is_empty() {
                                let exec_root_buf = exec_root.to_path_buf();
                                let outputs_owned = ctx.step.outputs.clone();
                                tokio::task::spawn_blocking(move || {
                                    let res = sumex_core::patch::collect_declared_output_files(
                                        &exec_root_buf,
                                        &outputs_owned,
                                    );
                                    if let Some(mut ov) = overlay {
                                        let _ = ov.unmount();
                                    }
                                    res
                                })
                                .await
                                .context("collect isolated outputs task panicked")??
                            } else {
                                if let Some(ov) = overlay {
                                    let _ = ov.unmount_async().await;
                                }
                                Vec::new()
                            };
                            Ok(IsolatedAttemptOutcome::Completed(Box::new(out), collected))
                        }

                        let (first_exec, first_outputs) =
                            match run_isolated_attempt(IsolatedAttemptCtx {
                                runner: &runner,
                                ws_root: &ws_root,
                                step: &step,
                                dispatch_ctx: &dispatch_ctx,
                                deferred_gate: deferred_gate.as_ref(),
                                cancel_rx: cancel_rx_step.clone(),
                                wave_fail_rx: wave_fail_rx_step.clone(),
                                secrets: &secrets,
                                runtime_secrets: &runtime_secrets,
                            })
                            .await?
                            {
                                IsolatedAttemptOutcome::Completed(out, outputs) => (*out, outputs),
                                IsolatedAttemptOutcome::WaveCancelled => {
                                    return Ok(emit_wave_cancelled_step(WaveCancelNotice {
                                        cas: &cas,
                                        tx: &tx_c,
                                        observer: observer_c.as_ref(),
                                        run_id: &run_id_c,
                                        step_id: &step.id,
                                        runner_backend: runner.backend_name(),
                                        duration_ms: step_spawned_at.elapsed().as_millis() as u64,
                                        advisory: step_is_advisory,
                                    })
                                    .await);
                                }
                            };
                        record_step_cache_telemetry(&metrics_step, &first_exec);
                        let first_out =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stdout);
                        let first_err =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stderr);
                        let mut total_duration_ms = first_exec.duration_ms;
                        let mut total_vm_boot_ms = first_exec.vm_boot_ms;
                        attempt_logs.push((
                            format!("attempt 1/{}", step.flakiness.max_retries.saturating_add(1)),
                            first_exec.exit_code,
                            first_out.clone(),
                            first_err.clone(),
                        ));

                        let mut chosen_exec = first_exec;
                        let mut chosen_stdout = first_out;
                        let mut chosen_stderr = first_err;
                        let mut winning_outputs = if chosen_exec.exit_code == 0 {
                            Some(first_outputs)
                        } else {
                            None
                        };

                        if chosen_exec.exit_code != 0 {
                            for retry_idx in 1..=step.flakiness.max_retries {
                                let prev_wait = current_attempt_queue_wait_ms
                                    .swap(0, std::sync::atomic::Ordering::SeqCst);
                                prior_attempt_queue_wait_ms
                                    .fetch_add(prev_wait, std::sync::atomic::Ordering::SeqCst);
                                reexecutions = reexecutions.saturating_add(1);
                                let (retry_exec, retry_outputs) =
                                    match run_isolated_attempt(IsolatedAttemptCtx {
                                        runner: &runner,
                                        ws_root: &ws_root,
                                        step: &step,
                                        dispatch_ctx: &dispatch_ctx,
                                        deferred_gate: deferred_gate.as_ref(),
                                        cancel_rx: cancel_rx_step.clone(),
                                        wave_fail_rx: wave_fail_rx_step.clone(),
                                        secrets: &secrets,
                                        runtime_secrets: &runtime_secrets,
                                    })
                                    .await?
                                    {
                                        IsolatedAttemptOutcome::Completed(out, outputs) => {
                                            (*out, outputs)
                                        }
                                        IsolatedAttemptOutcome::WaveCancelled => {
                                            return Ok(emit_wave_cancelled_step(WaveCancelNotice {
                                                cas: &cas,
                                                tx: &tx_c,
                                                observer: observer_c.as_ref(),
                                                run_id: &run_id_c,
                                                step_id: &step.id,
                                                runner_backend: runner.backend_name(),
                                                duration_ms: step_spawned_at.elapsed().as_millis()
                                                    as u64,
                                                advisory: step_is_advisory,
                                            })
                                        .await);
                                    }
                                };
                                record_step_cache_telemetry(&metrics_step, &retry_exec);
                                total_duration_ms =
                                    total_duration_ms.saturating_add(retry_exec.duration_ms);
                                total_vm_boot_ms =
                                    total_vm_boot_ms.saturating_add(retry_exec.vm_boot_ms);
                                let r_out = redact_bytes_dual(
                                    &secrets,
                                    &runtime_secrets,
                                    &retry_exec.stdout,
                                );
                                let r_err = redact_bytes_dual(
                                    &secrets,
                                    &runtime_secrets,
                                    &retry_exec.stderr,
                                );
                                attempt_logs.push((
                                    format!("retry {retry_idx}/{}", step.flakiness.max_retries),
                                    retry_exec.exit_code,
                                    r_out.clone(),
                                    r_err.clone(),
                                ));
                                if retry_exec.exit_code == 0 {
                                    flaky_detected = true;
                                    chosen_exec = retry_exec;
                                    chosen_stdout = r_out;
                                    chosen_stderr = r_err;
                                    winning_outputs = Some(retry_outputs);
                                    break;
                                }
                            }
                        }

                        if let Some(collected) = winning_outputs
                            && !collected.is_empty()
                        {
                            let ws_root_out = ws_root.clone();
                            tokio::task::spawn_blocking(move || {
                                sumex_core::patch::write_declared_outputs(&ws_root_out, &collected)
                            })
                            .await
                            .context("write isolated declared outputs task panicked")??;
                        }
                        chosen_exec.duration_ms = total_duration_ms;
                        chosen_exec.vm_boot_ms = total_vm_boot_ms;
                        (chosen_exec, chosen_stdout, chosen_stderr)
                    } else {
                        let mut wave_fail_exec = wave_fail_rx_step.clone();
                        let mut cancel_rx_exec = cancel_rx_step.clone();
                        let first_exec = tokio::select! {
                            biased;
                            () = wait_for_shutdown(&mut cancel_rx_exec) => {
                                return Err(anyhow::Error::new(RunCancelledError {
                                    reason: format!("run cancelled during step '{}'", step.id),
                                }));
                            }
                            () = wait_for_shutdown(&mut wave_fail_exec) => {
                                return Ok(emit_wave_cancelled_step(WaveCancelNotice {
                                    cas: &cas,
                                    tx: &tx_c,
                                    observer: observer_c.as_ref(),
                                    run_id: &run_id_c,
                                    step_id: &step.id,
                                    runner_backend: runner.backend_name(),
                                    duration_ms: step_spawned_at.elapsed().as_millis() as u64,
                                    advisory: step_is_advisory,
                                }).await);
                            }
                            res = runner.execute_step_with_context(&ws_root, &step, &dispatch_ctx) => {
                                match res {
                                    Ok(out) => out,
                                    Err(e) => {
                                        if let Some(gate_out) = deferred_gate
                                            .as_ref()
                                            .and_then(|g| g.take_outcome())
                                        {
                                            match gate_out {
                                                EngineGateOutcome::WaveCancelled => {
                                                    return Ok(emit_wave_cancelled_step(
                                                        WaveCancelNotice {
                                                            cas: &cas,
                                                            tx: &tx_c,
                                                            observer: observer_c.as_ref(),
                                                            run_id: &run_id_c,
                                                            step_id: &step.id,
                                                            runner_backend: runner.backend_name(),
                                                            duration_ms: step_spawned_at
                                                                .elapsed()
                                                                .as_millis()
                                                                as u64,
                                                            advisory: step_is_advisory,
                                                        },
                                                    )
                                                    .await);
                                                }
                                                EngineGateOutcome::Cancelled(reason) => {
                                                    return Err(anyhow::Error::new(
                                                        RunCancelledError { reason },
                                                    ));
                                                }
                                                EngineGateOutcome::QueueFull {
                                                    group,
                                                    max_depth,
                                                } => {
                                                    return Err(anyhow::Error::new(
                                                        QueueFullError { group, max_depth },
                                                    ));
                                                }
                                            }
                                        }
                                        return Err(anyhow::anyhow!(
                                            "{}",
                                            redact_str_dual(
                                                &secrets,
                                                &runtime_secrets,
                                                &e.to_string()
                                            )
                                        ));
                                    }
                                }
                            }
                        };
                        // Redact any Control Plane secrets or token patterns BEFORE storing in CAS or distilling
                        record_step_cache_telemetry(&metrics_step, &first_exec);
                        let clean_stdout =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stdout);
                        let clean_stderr =
                            redact_bytes_dual(&secrets, &runtime_secrets, &first_exec.stderr);
                        (first_exec, clean_stdout, clean_stderr)
                    };

                    let raw_combined = if reexecutions == 0 {
                        let mut buf =
                            Vec::with_capacity(clean_stdout.len() + clean_stderr.len() + 1);
                        buf.extend_from_slice(&clean_stdout);
                        if !clean_stderr.is_empty() {
                            buf.push(b'\n');
                            buf.extend_from_slice(&clean_stderr);
                        }
                        buf
                    } else {
                        let mut buf = Vec::new();
                        for (idx, (label, exit_code, out, err)) in attempt_logs.iter().enumerate() {
                            if idx > 0 {
                                buf.push(b'\n');
                            }
                            buf.extend_from_slice(
                                format!("--- [sumex] {label} (exit_code={exit_code}) ---\n")
                                    .as_bytes(),
                            );
                            buf.extend_from_slice(out);
                            if !err.is_empty() {
                                if !out.is_empty() && !out.ends_with(b"\n") {
                                    buf.push(b'\n');
                                }
                                buf.extend_from_slice(err);
                            }
                        }
                        buf
                    };
                    let raw_log_len = raw_combined.len() as u64;
                    let raw_log_hash = cas.put_blob(&raw_combined).await?;

                    let passed = exec.exit_code == 0;
                    let mut distilled_opt: Option<DistilledDiagnostics> = None;
                    let mut distilled_json: Option<String> = None;
                    let should_distill =
                        !passed || step.distiller == sumex_core::DistillerKind::Sarif;

                    if should_distill {
                        let ws_root_distill = ws_root.clone();
                        let workdir_distill = step.workdir.clone();
                        let run_id_distill = run_id_c.clone();
                        let step_id_distill = step.id.clone();
                        let distiller_kind = step.distiller;
                        let raw_log_hash_distill = raw_log_hash.clone();
                        let mut diag = tokio::task::spawn_blocking(move || {
                            let diag_ws = sumex_runner::resolve_contained_workdir(
                                &ws_root_distill,
                                &workdir_distill,
                            )
                            .unwrap_or(ws_root_distill);
                            distill_output(&DistillRequest {
                                run_id: &run_id_distill,
                                step_id: &step_id_distill,
                                kind: &distiller_kind,
                                raw_stdout: &clean_stdout,
                                raw_stderr: &clean_stderr,
                                raw_log_cas_hash: &raw_log_hash_distill,
                                workspace_root: Some(&diag_ws),
                                max_diagnostics: DEFAULT_STEP_STORED_MAX_DIAGNOSTICS,
                                max_tokens: None,
                            })
                        })
                        .await
                        .context("distill_output task panicked")?;
                        let trimmed_wd = step.workdir.trim();
                        diag.workdir =
                            (!trimmed_wd.is_empty() && trimmed_wd != "." && trimmed_wd != "./")
                                .then(|| trimmed_wd.to_string());
                        diag.flakiness.reexecutions = reexecutions;
                        diag.flakiness.flaky_detected = flaky_detected;
                        diag.flakiness.verified_deterministic = !flaky_detected;
                        redact_diagnostics_with(&mut diag, |s| {
                            redact_str_dual(&secrets, &runtime_secrets, s)
                        });

                        if !passed || !diag.diagnostics.is_empty() {
                            let dj = serde_json::to_string(&diag)?;
                            emit_run_event(
                                &tx_c,
                                observer_c.as_ref(),
                                pb::RunEvent {
                                    run_id: run_id_c.clone(),
                                    timestamp_unix_ms: unix_now_ms(),
                                    payload: Some(pb::run_event::Payload::DiagnosticsReady(
                                        pb::DiagnosticsReadyEvent {
                                            step_id: step.id.clone(),
                                            distilled_json: dj.clone(),
                                            compression_ratio: diag.compression.compression_ratio,
                                        },
                                    )),
                                },
                            );
                            distilled_json = Some(dj);
                            distilled_opt = Some(diag);
                        }
                    }

                    let (output_digests, written_outputs) = if passed {
                        let collected_outputs = if allow_cache_write
                            && step.cache_policy == CachePolicy::ReadWrite
                            && !flaky_detected
                        {
                            let (cached_outputs, output_bytes) =
                                collect_and_store_outputs_with_bytes(&cas, &ws_root, &step.outputs)
                                    .await?;
                            let entry = ActionCacheEntry {
                                action_key,
                                exit_code: exec.exit_code,
                                raw_log_cas_hash: raw_log_hash.clone(),
                                distilled_json: distilled_json.clone(),
                                duration_ms: exec.duration_ms,
                                outputs: cached_outputs.clone(),
                            };
                            if let Err(err) = cas.put_action_cache(&entry).await {
                                warn!(
                                    run_id = %run_id_c,
                                    step_id = %step.id,
                                    error = %err,
                                    "failed persisting exact action cache entry"
                                );
                            } else {
                                gc_watermark_step
                                    .note_write(raw_log_len.saturating_add(output_bytes));
                            }

                            if let Some(ast_key) = ast_action_key {
                                let ast_entry = ActionCacheEntry {
                                    action_key: ast_key,
                                    exit_code: exec.exit_code,
                                    raw_log_cas_hash: raw_log_hash.clone(),
                                    distilled_json,
                                    duration_ms: exec.duration_ms,
                                    outputs: cached_outputs.clone(),
                                };
                                if let Err(err) = cas.put_action_cache(&ast_entry).await {
                                    warn!(
                                        run_id = %run_id_c,
                                        step_id = %step.id,
                                        error = %err,
                                        "failed persisting AST action cache entry"
                                    );
                                }
                            }
                            cached_outputs
                        } else if !step.outputs.is_empty() {
                            collect_and_store_outputs(&cas, &ws_root, &step.outputs).await?
                        } else {
                            Vec::new()
                        };
                        let paths: Vec<String> =
                            collected_outputs.iter().map(|o| o.path.clone()).collect();
                        let digests = collected_outputs
                            .iter()
                            .map(|o| SlsaArtifactDigest {
                                name: format!("step/{}/{}", step.id, o.path),
                                sha256: o.cas_hash.clone(),
                            })
                            .collect();
                        (digests, paths)
                    } else {
                        (Vec::new(), Vec::new())
                    };
                    let mutated_in_place =
                        step_mutated_in_place(retry_enabled, runner.isolates_workspace());

                    let summary = RunStepResult {
                        step_id: step.id.clone(),
                        state: step_terminal_state(passed, step.blocking).to_string(),
                        cache_hit: "NONE".to_string(),
                        duration_ms: exec.duration_ms,
                        exit_code: exec.exit_code,
                        flaky_detected,
                        raw_log_cas_hash: raw_log_hash,
                        runner_backend: exec.runner_backend,
                        vm_boot_ms: exec.vm_boot_ms,
                        worker_id: exec.worker_id,
                        l1_cache_hits: exec.l1_cache_hits,
                        blobs_fetched: exec.blobs_fetched,
                        output_digests,
                        advisory: step_is_advisory,
                        queue_wait_ms: claimed_queue_wait_ms
                            .load(std::sync::atomic::Ordering::SeqCst),
                    };

                    emit_run_event(
                        &tx_c,
                        observer_c.as_ref(),
                        pb::RunEvent {
                            run_id: run_id_c.clone(),
                            timestamp_unix_ms: unix_now_ms(),
                            payload: Some(pb::run_event::Payload::StepFinished(
                                pb::StepFinishedEvent {
                                    summary: Some(step_to_pb(&summary)),
                                },
                            )),
                        },
                    );

                    let mutant_updates = if allow_compiler_cache_write && !flaky_detected {
                        exec.mutant_cache_updates
                    } else {
                        Vec::new()
                    };

                    Ok::<
                        (
                            RunStepResult,
                            Option<DistilledDiagnostics>,
                            Vec<String>,
                            bool,
                            Vec<u8>,
                        ),
                        anyhow::Error,
                    >((
                        summary,
                        distilled_opt,
                        written_outputs,
                        mutated_in_place,
                        mutant_updates,
                    ))
                });
                    }
                    if runner_err.is_some() {
                        break;
                    }
                }
            }
            if runner_err.is_some() {
                break;
            }
            if in_flight.is_empty() {
                break;
            }
            let joined = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut cancel_rx_run) => {
                    runner_err = Some(anyhow::Error::new(RunCancelledError {
                        reason: "run superseded while executing DAG".to_string(),
                    }));
                    break;
                }
                joined = in_flight.join_next() => joined,
            };
            let Some(joined) = joined else {
                break;
            };
            match joined {
                Ok(Ok((summary, diag_opt, written_outputs, mutated_in_place, mutant_updates))) => {
                    if mutated_in_place {
                        wave_requires_full_scan = true;
                    } else {
                        wave_dirty_paths.extend(written_outputs);
                    }
                    if summary.state == "PASSED" {
                        passed_steps.insert(summary.step_id.clone());
                        if !mutant_updates.is_empty() {
                            pending_mutant_updates.push(mutant_updates);
                        }
                        if !any_failed {
                            scheduler.on_step_passed(
                                &summary.step_id,
                                &dag,
                                &step_duration_estimates,
                            );
                        }
                    } else if summary.state != "CANCELLED" && summary.state != "ADVISORY_FAILED" {
                        any_failed = true;
                        scheduler.clear_ready();
                        let _ = failure_cancel_tx.send(true);
                    }
                    if let Some(d) = diag_opt {
                        self.compression_ratio_hist
                            .record(d.compression.compression_ratio, &[]);
                        all_diagnostics.push(d);
                    }
                    step_results.push(summary);
                }
                Ok(Err(step_err)) => {
                    runner_err = Some(step_err);
                    break;
                }
                Err(join_err) => {
                    runner_err = Some(anyhow::anyhow!("step worker task failed: {join_err}"));
                    break;
                }
            }
        }
        if let Some(err) = runner_err {
            in_flight.abort_all();
            while in_flight.join_next().await.is_some() {}
            return Err(WaveFailure {
                err,
                step_results,
                diagnostics: all_diagnostics,
                dag: Some(Box::new(dag)),
            });
        }
        // Commit per-mutant cache updates ONLY when the entire DAG passed
        // so `--baseline skip` cannot poison L2 mutant_cache when any step fails.
        if !any_failed {
            for raw in pending_mutant_updates {
                let entries = decode_mutant_cache_updates(&raw, &sub.repo_id, 10_000);
                if !entries.is_empty() {
                    let _ = self.cas.put_mutant_outcomes(&entries).await;
                }
            }
        }

        // 3. Optional LLM-as-a-Judge Evals (OpenAI-compatible endpoint)
        let mut eval_verdicts = Vec::new();
        if !any_failed && !dag.evals.is_empty() {
            if let Some(eval_client) = &self.eval_client {
                let raw_summary_json = serde_json::to_string(&step_results).unwrap_or_default();
                let redacted_summary_json = self.redact_str(&raw_summary_json);
                let redacted_diff = self.redact_str(&sub.unified_diff);
                for eval_spec in &dag.evals {
                    if !eval_should_run(eval_spec, &dag, sub, &passed_steps) {
                        continue;
                    }
                    let mut redacted_spec = eval_spec.clone();
                    redacted_spec.rubric = self.redact_str(&eval_spec.rubric);
                    match eval_client
                        .run_eval(&redacted_spec, &redacted_diff, &redacted_summary_json)
                        .await
                    {
                        Ok(mut verdict) => {
                            verdict.reasoning = self.redact_str(&verdict.reasoning);
                            if eval_spec.blocking && !verdict.passed {
                                any_failed = true;
                            }
                            eval_verdicts.push(verdict);
                        }
                        Err(e) => {
                            let redacted_err = self.redact_str(&format!("eval error: {e}"));
                            warn!(eval_id = %eval_spec.id, error = %redacted_err, "LLM-as-a-Judge eval failed");
                            if eval_spec.blocking {
                                any_failed = true;
                            }
                            eval_verdicts.push(EvalVerdict {
                                eval_id: eval_spec.id.clone(),
                                model: eval_client.model().to_string(),
                                passed: false,
                                score: 0.0,
                                reasoning: redacted_err,
                            });
                        }
                    }
                }
            } else {
                for eval_spec in &dag.evals {
                    if !eval_should_run(eval_spec, &dag, sub, &passed_steps) {
                        continue;
                    }
                    let reasoning = if eval_spec.blocking {
                        any_failed = true;
                        warn!(
                            eval_id = %eval_spec.id,
                            "blocking evalStep failed closed because --eval-endpoint is not configured"
                        );
                        "SKIPPED (unconfigured): blocking evalStep requires --eval-endpoint (SUMEX_EVAL_ENDPOINT)"
                    } else {
                        "SKIPPED (unconfigured): advisory evalStep skipped because --eval-endpoint (SUMEX_EVAL_ENDPOINT) is not configured"
                    };
                    eval_verdicts.push(EvalVerdict {
                        eval_id: eval_spec.id.clone(),
                        model: "unconfigured".to_string(),
                        passed: false,
                        score: 0.0,
                        reasoning: reasoning.to_string(),
                    });
                }
            }
        }

        Ok(DagExecutionOutcome {
            dag,
            pipeline_sha256,
            step_results,
            diagnostics: all_diagnostics,
            eval_verdicts,
            any_failed,
        })
    }

    async fn emit_provenance_and_audit(
        &self,
        input: ProvenanceAuditInput<'_>,
    ) -> Result<(String, Option<String>)> {
        let ProvenanceAuditInput {
            run_id,
            sub,
            virtual_tree_hash,
            run_state,
            policy_eval,
            steps,
            dag,
            pipeline_sha256,
            head_sha,
            allow_provenance_signing,
            force_high_risk_isolation,
        } = input;
        let resolved_git_commit = head_sha.filter(|s| is_immutable_git_commit(s));
        let now = unix_now_ms();
        let step_hashes: Vec<(String, String)> = steps
            .iter()
            .map(|s| (s.step_id.clone(), s.raw_log_cas_hash.clone()))
            .collect();
        let declared_outputs: Vec<SlsaArtifactDigest> = steps
            .iter()
            .flat_map(|s| s.output_digests.iter().cloned())
            .collect();
        let policy_summary = SlsaPolicySummary::from_evaluation(policy_eval);
        let effective_stages = collect_effective_run_stages(&sub.stages, steps, dag);
        let stage_labels: Vec<String> = effective_stages
            .iter()
            .map(|s| s.as_str().to_string())
            .collect();
        let slsa_input = SlsaProvenanceInput {
            run_id,
            repo_id: &sub.repo_id,
            base_commit: &sub.base_commit,
            virtual_tree_hash,
            runner_backend: self.runner.backend_name(),
            actor: &sub.actor,
            step_log_hashes: &step_hashes,
            finished_on_unix_ms: now,
            git_commit: resolved_git_commit,
            declared_outputs: &declared_outputs,
            pipeline_sha256,
            policy_summary: Some(&policy_summary),
            stages: &stage_labels,
        };
        let signing_authorized = is_provenance_signing_authorized(
            allow_provenance_signing,
            force_high_risk_isolation,
            sub.preapplied_diff,
            sub.extra_files.is_empty(),
            &policy_eval.decision,
            resolved_git_commit,
        );
        let will_sign = signing_authorized
            && crate::provenance::should_sign_run(
                &self.provenance_signing,
                &effective_stages,
                run_state,
            );
        let slsa = build_slsa_statement_for_run(
            &slsa_input,
            strict_slsa_required(self.provenance_signing.fail_closed, will_sign),
        )
        .map_err(|err| anyhow::anyhow!("{}", self.redact_str(&format!("{err:#}"))))?;
        let slsa_bytes = serde_json::to_vec(&slsa)?;
        let provenance_cas_hash = self.cas.put_blob(&slsa_bytes).await?;

        let provenance_bundle_cas_hash = if will_sign {
            match crate::provenance::sign_slsa_statement_with_cosign(
                &self.provenance_signing,
                &slsa_bytes,
            )
            .await
            {
                Ok(outcome) => {
                    let bundle_hash = self.cas.put_blob(&outcome.bundle_bytes).await?;
                    info!(
                        run_id = %run_id,
                        used_tsa_failover = outcome.used_tsa_failover,
                        bundle = %bundle_hash,
                        "signed SLSA v1.0 provenance statement"
                    );
                    Some(bundle_hash)
                }
                Err(err) if self.provenance_signing.fail_closed => {
                    let redacted = self.redact_str(&format!("{err:#}"));
                    let _ = self
                        .append_audit_record(AuditRecord {
                            timestamp_unix_ms: now,
                            actor: sub.actor.clone(),
                            run_id: run_id.to_string(),
                            repo_id: sub.repo_id.clone(),
                            base_commit: sub.base_commit.clone(),
                            virtual_tree_hash: virtual_tree_hash.to_string(),
                            run_state: "PROVENANCE_SIGNING_FAILED".to_string(),
                            policy_decision: format!("{:?}", policy_eval.decision).to_uppercase(),
                            risk_level: format!("{:?}", policy_eval.risk_level).to_uppercase(),
                            provenance_cas_hash: provenance_cas_hash.clone(),
                        })
                        .await;
                    return Err(anyhow::anyhow!(
                        "provenance signing failed in fail-closed mode: {redacted}"
                    ));
                }
                Err(err) => {
                    let redacted = self.redact_str(&format!("{err:#}"));
                    warn!(
                        run_id = %run_id,
                        error = %redacted,
                        "provenance signing failed (fail-open); keeping unsigned SLSA statement"
                    );
                    None
                }
            }
        } else {
            None
        };

        self.append_audit_record(AuditRecord {
            timestamp_unix_ms: now,
            actor: sub.actor.clone(),
            run_id: run_id.to_string(),
            repo_id: sub.repo_id.clone(),
            base_commit: sub.base_commit.clone(),
            virtual_tree_hash: virtual_tree_hash.to_string(),
            run_state: run_state.to_string(),
            policy_decision: format!("{:?}", policy_eval.decision).to_uppercase(),
            risk_level: format!("{:?}", policy_eval.risk_level).to_uppercase(),
            provenance_cas_hash: provenance_cas_hash.clone(),
        })
        .await?;

        Ok((provenance_cas_hash, provenance_bundle_cas_hash))
    }

    async fn record_and_persist_run(
        &self,
        result: &RunResult,
        actor: &AuditActor,
        dag: Option<&sumex_core::DagSpec>,
    ) -> Result<()> {
        let mut cache_hits_exact = 0u64;
        let mut cache_hits_ast = 0u64;
        let mut cache_misses = 0u64;
        let mut compute_vcpu_ms = 0u64;

        for step in &result.steps {
            match step.cache_hit.as_str() {
                "EXACT_CAS" => {
                    cache_hits_exact += 1;
                }
                "AST_EARLY_CUTOFF" => {
                    cache_hits_ast += 1;
                }
                _ => {
                    cache_misses += 1;
                    let vcpus = dag
                        .and_then(|d| d.step_by_id(&step.step_id))
                        .map(|spec| u64::from(spec.resources.vcpus.max(1)))
                        .unwrap_or(1);
                    compute_vcpu_ms = compute_vcpu_ms
                        .saturating_add(step.duration_ms.max(1).saturating_mul(vcpus));
                }
            }
        }

        let tokens_saved: u64 = result
            .diagnostics
            .iter()
            .map(|d| d.compression.estimated_tokens_saved as u64)
            .sum();

        self.patch_to_feedback_hist
            .record(result.patch_to_feedback_ms as f64, &[]);
        let steps_executed = (result.steps.len() as u64).max(
            cache_hits_exact
                .saturating_add(cache_hits_ast)
                .saturating_add(cache_misses),
        );
        self.metrics.record_run(&crate::metrics::RunMetricsRecord {
            state: &result.state,
            patch_to_feedback_ms: result.patch_to_feedback_ms,
            tokens_saved,
            compute_vcpu_ms,
            exact_hits: cache_hits_exact,
            ast_hits: cache_hits_ast,
            misses: cache_misses,
            steps_executed,
        });
        for diag in &result.diagnostics {
            self.metrics
                .record_compression_ratio(diag.compression.compression_ratio);
        }

        let session_id = actor
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let model_name = actor
            .model_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let mut stored = StoredRun {
            run_id: result.run_id.clone(),
            repo_id: result.repo_id.clone(),
            base_commit: result.base_commit.clone(),
            virtual_tree_hash: result.virtual_tree_hash.clone(),
            state: result.state.clone(),
            patch_to_feedback_ms: result.patch_to_feedback_ms,
            policy_json: serde_json::to_string(&result.policy)?,
            steps_json: serde_json::to_string(&result.steps)?,
            diagnostics_json: serde_json::to_string(&result.diagnostics)?,
            provenance_cas_hash: result.provenance_cas_hash.clone(),
            provenance_bundle_cas_hash: result
                .provenance_bundle_cas_hash
                .clone()
                .unwrap_or_default(),
            actor_json: serde_json::to_string(actor)?,
            actor_id: actor.identity.clone(),
            actor_kind: actor.kind.clone(),
            model_name,
            session_id: session_id.clone(),
            attempt_number: 0,
            tokens_saved,
            compute_vcpu_ms,
            cache_hits_exact,
            cache_hits_ast,
            cache_misses,
            eval_verdicts_json: serde_json::to_string(&result.eval_verdicts)?,
        };

        if let Some(ref sid) = session_id {
            let now_ms = unix_now_ms();
            let attempt_number = self.cas.upsert_run_with_attempt(&stored).await?;
            self.invalidate_metrics_finops_cache().await;
            stored.attempt_number = attempt_number;
            let mut map = self.session_attempts.lock().await;
            if result.state == "PASSED" {
                self.convergence_loops_hist
                    .record(attempt_number as f64, &[]);
                self.metrics.record_convergence_loops(attempt_number);
                map.remove_and_prune(sid, now_ms, SESSION_ATTEMPTS_TTL_MS);
            } else {
                map.insert_bounded(
                    sid,
                    attempt_number,
                    now_ms,
                    MAX_SESSION_ATTEMPTS_CACHE,
                    SESSION_ATTEMPTS_TTL_MS,
                );
            }
            Ok(())
        } else {
            self.cas.upsert_run(&stored).await?;
            self.invalidate_metrics_finops_cache().await;
            Ok(())
        }
    }

    pub(super) fn resolve_repo_path(&self, repo_id: &str) -> Option<PathBuf> {
        let root = self.repo_root.as_ref()?;
        let canonical_root = std::fs::canonicalize(root).ok()?;
        if !canonical_root.is_dir() || repo_id.is_empty() || repo_id.contains('\0') {
            return None;
        }
        let p = Path::new(repo_id);
        if p.is_absolute() {
            if let Ok(canon_p) = std::fs::canonicalize(p)
                && canon_p.is_dir()
                && canon_p.starts_with(&canonical_root)
            {
                return Some(canon_p);
            }
            return None;
        }

        let mut normal_count = 0usize;
        for comp in p.components() {
            match comp {
                std::path::Component::Normal(_) => normal_count += 1,
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => return None,
            }
        }
        if normal_count == 0 {
            return Some(canonical_root);
        }

        if let Ok(canon_cand) = std::fs::canonicalize(canonical_root.join(p))
            && canon_cand.is_dir()
            && canon_cand.starts_with(&canonical_root)
        {
            return Some(canon_cand);
        }

        if let Some((owner, name)) = repo_id.split_once('/')
            && !name.contains('/')
            && is_single_normal_component(owner)
            && is_single_normal_component(name)
            && let Ok(canon_name) = std::fs::canonicalize(canonical_root.join(name))
            && canon_name.is_dir()
            && canon_name.starts_with(&canonical_root)
        {
            return Some(canon_name);
        }

        warn!(
            repo_id,
            "no base repo directory found; running purely from extra_files"
        );
        None
    }
}

fn compute_allow_warm_trunk_routing(
    policy_eval: &sumex_policy::PolicyEvaluation,
    authoritative_trunk_push: bool,
    preapplied_diff: bool,
    extra_files_empty: bool,
    force_high_risk_isolation: bool,
) -> bool {
    authoritative_trunk_push
        && preapplied_diff
        && extra_files_empty
        && !force_high_risk_isolation
        && policy_eval.decision != sumex_policy::PolicyDecision::Block
        && !policy_eval.violations.iter().any(|v| {
            v.starts_with("PIPELINE_MODIFIED")
                || v.starts_with("TEST_ASSERTIONS_REMOVED")
                || v.starts_with("BRANCH_DIFF_TRUNCATED")
                || v.starts_with("BRANCH_DIFF_UNAVAILABLE")
        })
}

fn compute_allow_compiler_cache_write(
    force_high_risk_isolation: bool,
    policy_eval: &sumex_policy::PolicyEvaluation,
    step: &sumex_core::StepSpec,
) -> bool {
    !force_high_risk_isolation
        && policy_eval.risk_level == sumex_policy::RiskLevel::Low
        && matches!(
            policy_eval.decision,
            sumex_policy::PolicyDecision::Allow | sumex_policy::PolicyDecision::AutoMerge
        )
        && policy_eval.violations.is_empty()
        && policy_eval
            .blast_radius_contributors
            .iter()
            .all(|c| !c.contains("sensitive prefix"))
        && step.isolation != sumex_core::IsolationTier::EphemeralVm
        && step.stage != sumex_core::Stage::Release
}

fn is_cargo_metadata_only_command(cmd: &[String]) -> bool {
    fn basename(s: &str) -> &str {
        s.rsplit('/').next().unwrap_or(s)
    }
    let mut iter = cmd.iter();
    let Some(first) = iter.next() else {
        return false;
    };
    let exe = if basename(first) == "env" {
        iter.find(|s| !s.contains('='))
    } else {
        Some(first)
    };
    if exe.is_none_or(|s| basename(s) != "cargo") {
        return false;
    }
    let subcmd = match iter.next() {
        Some(s) if s.starts_with('+') => iter.next(),
        other => other,
    };
    subcmd.is_some_and(|sub| {
        matches!(
            sub.as_str(),
            "check" | "clippy" | "doc" | "fmt" | "metadata" | "deny" | "audit" | "tree"
        )
    })
}

fn is_cargo_metadata_only_step(step: &sumex_core::StepSpec) -> bool {
    if !step.commands.is_empty() {
        step.commands
            .iter()
            .all(|c| is_cargo_metadata_only_command(c))
    } else if !step.command.is_empty() {
        is_cargo_metadata_only_command(&step.command)
    } else {
        false
    }
}

fn compute_hydrate_cargo_target_seed(
    allow_compiler_cache_write: bool,
    authoritative_trunk_push: bool,
    preapplied_diff: bool,
    extra_files_empty: bool,
    run_stages: &[sumex_core::Stage],
    step: &sumex_core::StepSpec,
) -> bool {
    allow_compiler_cache_write
        && authoritative_trunk_push
        && preapplied_diff
        && extra_files_empty
        && (step.stage == sumex_core::Stage::PostMerge
            || run_stages.contains(&sumex_core::Stage::PostMerge))
        && !run_stages.contains(&sumex_core::Stage::Release)
        && step.stage != sumex_core::Stage::Release
        && step.isolation != sumex_core::IsolationTier::EphemeralVm
        && !is_cargo_metadata_only_step(step)
}

fn record_step_cache_telemetry(
    metrics: &crate::metrics::MetricsRegistry,
    exec: &sumex_runner::StepExecutionOutput,
) {
    metrics.record_compiler_cache(exec.compiler_cache_hits, exec.compiler_cache_misses);
    if let Some(outcome) = exec
        .seed_hydration_outcome
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        metrics.record_seed_hydration(outcome, exec.seed_hydration_ms);
    }
}

fn apply_best_effort<T>(best_effort: bool, res: Result<T>) -> Result<Option<T>> {
    if best_effort {
        Ok(res.ok())
    } else {
        res.map(Some)
    }
}

fn queue_contains_patch(mq: &sumex_core::SpeculativeMergeQueue, patch_id: &str) -> bool {
    mq.snapshot().0.iter().any(|p| p.patch_id == patch_id)
}

fn lane_has_pending_entries(
    mq: &sumex_core::SpeculativeMergeQueue,
    lane_key: &(String, String),
) -> bool {
    mq.snapshot()
        .0
        .iter()
        .any(|p| p.repo_id == lane_key.0 && p.base_commit == lane_key.1)
}

const MAX_SPECULATION_RETRIES: usize = 16;

fn exceeded_respec_retries(retries: usize) -> bool {
    retries >= MAX_SPECULATION_RETRIES
}

fn should_wait_after_stack_conflict(stack_len: usize) -> bool {
    stack_len > 1
}

fn path_touches_sumex_dir(path: &str) -> bool {
    let norm = normalize_rel_path_for_check(path);
    norm.eq_ignore_ascii_case(".sumex")
        || norm
            .get(..7)
            .is_some_and(|pref| pref.eq_ignore_ascii_case(".sumex/"))
}

fn should_bypass_speculative_queue(
    speculative_queue: bool,
    force_high_risk_isolation: bool,
    touched_paths: &[String],
) -> bool {
    !speculative_queue
        || force_high_risk_isolation
        || touched_paths.iter().any(|p| path_touches_sumex_dir(p))
}

fn promoted_waiter_outcome(
    run_id: &str,
    status: Option<MergeExecutionStatus>,
) -> (&'static str, Option<anyhow::Error>) {
    match status {
        Some(MergeExecutionStatus::Failed) => (
            "FAILED",
            Some(anyhow::anyhow!(
                "auto-merge failed during lane head promotion for '{run_id}'"
            )),
        ),
        Some(MergeExecutionStatus::Blocked) => ("BLOCKED_BY_POLICY", None),
        _ => ("PASSED", None),
    }
}

fn resolve_stack_trust_options(
    base: &TrustedExecutionOptions,
    promoted: &[PromotedLayer],
    active_metas: &[(bool, Option<&str>)],
) -> TrustedExecutionOptions {
    let mut effective = base.clone();
    effective.force_high_risk_isolation = base.force_high_risk_isolation
        || promoted.iter().any(|pr| pr.force_high_risk_isolation)
        || active_metas.iter().any(|(force, _)| *force);
    effective.trusted_pipeline_ts = base
        .trusted_pipeline_ts
        .clone()
        .or_else(|| {
            promoted
                .iter()
                .find_map(|pr| pr.trusted_pipeline_ts.clone())
        })
        .or_else(|| {
            active_metas
                .iter()
                .find_map(|(_, ts)| ts.map(ToOwned::to_owned))
        });
    effective
}

struct LanePromotionGuard<'a> {
    merge_queue: &'a std::sync::Mutex<sumex_core::SpeculativeMergeQueue>,
    notify: Arc<tokio::sync::Notify>,
    lane_key: (String, String),
    finished: bool,
}

impl<'a> LanePromotionGuard<'a> {
    fn new(
        merge_queue: &'a std::sync::Mutex<sumex_core::SpeculativeMergeQueue>,
        notify: Arc<tokio::sync::Notify>,
        lane_key: (String, String),
    ) -> Self {
        Self {
            merge_queue,
            notify,
            lane_key,
            finished: false,
        }
    }

    fn finish_locked(&mut self, mq: &mut sumex_core::SpeculativeMergeQueue) {
        if !self.finished {
            mq.end_lane_promotion(&self.lane_key.0, &self.lane_key.1);
            self.finished = true;
        }
    }
}

impl Drop for LanePromotionGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let mut mq = self
                .merge_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            mq.end_lane_promotion(&self.lane_key.0, &self.lane_key.1);
            drop(mq);
            self.notify.notify_waiters();
            self.finished = true;
        }
    }
}

fn preserve_individual_policy_floor(
    mut combined: PolicyEvaluation,
    individual: &PolicyEvaluation,
    force_high_risk_isolation: bool,
) -> PolicyEvaluation {
    if force_high_risk_isolation {
        combined.risk_level = sumex_policy::RiskLevel::High;
        if combined.decision == PolicyDecision::AutoMerge {
            combined.decision = PolicyDecision::HumanReviewRequired;
        }
    }
    if individual.decision == PolicyDecision::HumanReviewRequired
        && combined.decision == PolicyDecision::AutoMerge
    {
        combined.decision = PolicyDecision::HumanReviewRequired;
    }
    combined
}

fn should_retry_after_wave_error(
    is_cancelled: bool,
    was_respec: bool,
    ext_cancelled: bool,
) -> bool {
    is_cancelled && was_respec && !ext_cancelled
}

fn merge_gate_receipt(
    individual: &PolicyEvaluation,
    combined: &PolicyEvaluation,
    force_high_risk_isolation: bool,
) -> Option<super::merge_queue_exec::MergeExecutionReceipt> {
    if individual.decision == PolicyDecision::Block || combined.decision == PolicyDecision::Block {
        Some(super::merge_queue_exec::MergeExecutionReceipt {
            status: MergeExecutionStatus::Blocked,
            commit_oid: None,
            message: "auto-merge blocked by combined policy evaluation".to_string(),
        })
    } else if force_high_risk_isolation
        || individual.risk_level == sumex_policy::RiskLevel::High
        || combined.risk_level == sumex_policy::RiskLevel::High
        || individual.decision != PolicyDecision::AutoMerge
        || combined.decision != PolicyDecision::AutoMerge
    {
        Some(super::merge_queue_exec::MergeExecutionReceipt {
            status: MergeExecutionStatus::HeldForReview,
            commit_oid: None,
            message: "auto-merge held for human review after combined policy evaluation"
                .to_string(),
        })
    } else {
        None
    }
}

fn merge_cancel_receivers(
    ext_opt: Option<tokio::sync::watch::Receiver<bool>>,
    shutdown_opt: Option<tokio::sync::watch::Receiver<bool>>,
    registered_cancel_rx: tokio::sync::watch::Receiver<bool>,
) -> (
    tokio::sync::watch::Receiver<bool>,
    Option<tokio::task::JoinHandle<()>>,
) {
    if ext_opt.is_none() && shutdown_opt.is_none() {
        return (registered_cancel_rx, None);
    }
    let already_cancelled = *registered_cancel_rx.borrow()
        || ext_opt.as_ref().is_some_and(|r| *r.borrow())
        || shutdown_opt.as_ref().is_some_and(|r| *r.borrow());
    if already_cancelled {
        let (merged_tx, merged_rx) = tokio::sync::watch::channel(true);
        drop(merged_tx);
        return (merged_rx, None);
    }
    let (merged_tx, merged_rx) = tokio::sync::watch::channel(false);
    let mut ext_watch = ext_opt;
    let mut shutdown_watch = shutdown_opt;
    let mut reg_watch = Some(registered_cancel_rx);
    let handle = tokio::spawn(async move {
        tokio::select! {
            () = wait_for_shutdown(&mut ext_watch) => {
                let _ = merged_tx.send(true);
            }
            () = wait_for_shutdown(&mut shutdown_watch) => {
                let _ = merged_tx.send(true);
            }
            () = wait_for_shutdown(&mut reg_watch) => {
                let _ = merged_tx.send(true);
            }
            () = merged_tx.closed() => {}
        }
    });
    (merged_rx, Some(handle))
}

#[cfg(test)]
#[path = "runner_tests.rs"]
mod merge_queue_runner_tests;
