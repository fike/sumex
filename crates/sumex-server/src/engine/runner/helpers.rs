// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(crate) const DEFAULT_STEP_STORED_MAX_DIAGNOSTICS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::engine) enum WaveIndexAction {
    FullScan,
    IncrementalRefresh,
    Reuse,
}

pub(in crate::engine) fn classify_wave_index_action(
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

pub(in crate::engine) fn step_mutated_in_place(
    retry_enabled: bool,
    isolates_workspace: bool,
) -> bool {
    !retry_enabled && !isolates_workspace
}

pub(in crate::engine) fn should_defer_full_scan_until_in_flight_drains(
    requires_full_scan: bool,
    isolates_workspace: bool,
    has_in_flight: bool,
) -> bool {
    requires_full_scan && !isolates_workspace && has_in_flight
}

pub(in crate::engine) fn should_compute_ast_action_key(
    cache_policy: &CachePolicy,
    ast_enabled: bool,
    all_deps_passed: bool,
) -> bool {
    *cache_policy != CachePolicy::Disabled && ast_enabled && all_deps_passed
}

use crate::engine::runner_types::{QueueWaitOutcome, WaveCancelNotice};

pub(in crate::engine) async fn await_merge_queue_signal(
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
pub(in crate::engine) async fn reacquire_run_permit(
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
pub(in crate::engine) fn sanitize_mutant_tsv_field(raw: &str) -> String {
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
pub(in crate::engine) fn step_terminal_state(passed: bool, blocking: bool) -> &'static str {
    if passed {
        "PASSED"
    } else if blocking {
        "FAILED"
    } else {
        "ADVISORY_FAILED"
    }
}

pub(in crate::engine) fn resolve_target_execution_plan(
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

pub(in crate::engine) async fn emit_wave_cancelled_step(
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

pub(in crate::engine) fn compute_allow_warm_trunk_routing(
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

pub(in crate::engine) fn compute_authoritative_release(
    authoritative_release_tag: Option<&str>,
    policy_eval: &sumex_policy::PolicyEvaluation,
    preapplied_diff: bool,
    extra_files_empty: bool,
    force_high_risk_isolation: bool,
    run_stages: &[sumex_core::Stage],
) -> bool {
    authoritative_release_tag.is_some_and(|tag| !tag.trim().is_empty())
        && preapplied_diff
        && extra_files_empty
        && !force_high_risk_isolation
        && run_stages.contains(&sumex_core::Stage::Release)
        && policy_eval.decision != sumex_policy::PolicyDecision::Block
        && !policy_eval.violations.iter().any(|v| {
            v.starts_with("PIPELINE_MODIFIED")
                || v.starts_with("TEST_ASSERTIONS_REMOVED")
                || v.starts_with("BRANCH_DIFF_TRUNCATED")
                || v.starts_with("BRANCH_DIFF_UNAVAILABLE")
        })
}

pub(in crate::engine) fn step_needs_release_github_token(
    authoritative_release: bool,
    step: &sumex_core::StepSpec,
) -> bool {
    authoritative_release && sumex_runner::step_allows_ephemeral_release_env(step, false)
}

pub(in crate::engine) fn compute_allow_compiler_cache_write(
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

pub(in crate::engine) fn is_cargo_metadata_only_command(cmd: &[String]) -> bool {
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

pub(in crate::engine) fn is_cargo_metadata_only_step(step: &sumex_core::StepSpec) -> bool {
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

pub(in crate::engine) fn compute_hydrate_cargo_target_seed(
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

pub(in crate::engine) fn record_step_cache_telemetry(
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

pub(in crate::engine) fn apply_best_effort<T>(
    best_effort: bool,
    res: Result<T>,
) -> Result<Option<T>> {
    if best_effort {
        Ok(res.ok())
    } else {
        res.map(Some)
    }
}

pub(in crate::engine) fn queue_contains_patch(
    mq: &sumex_core::SpeculativeMergeQueue,
    patch_id: &str,
) -> bool {
    mq.snapshot().0.iter().any(|p| p.patch_id == patch_id)
}

pub(in crate::engine) fn lane_has_pending_entries(
    mq: &sumex_core::SpeculativeMergeQueue,
    lane_key: &(String, String),
) -> bool {
    mq.snapshot()
        .0
        .iter()
        .any(|p| p.repo_id == lane_key.0 && p.base_commit == lane_key.1)
}

pub(in crate::engine) const MAX_SPECULATION_RETRIES: usize = 16;

pub(in crate::engine) fn exceeded_respec_retries(retries: usize) -> bool {
    retries >= MAX_SPECULATION_RETRIES
}

pub(in crate::engine) fn should_wait_after_stack_conflict(stack_len: usize) -> bool {
    stack_len > 1
}

pub(in crate::engine) fn path_touches_sumex_dir(path: &str) -> bool {
    let norm = normalize_rel_path_for_check(path);
    norm.eq_ignore_ascii_case(".sumex")
        || norm
            .get(..7)
            .is_some_and(|pref| pref.eq_ignore_ascii_case(".sumex/"))
}

pub(in crate::engine) fn should_bypass_speculative_queue(
    speculative_queue: bool,
    force_high_risk_isolation: bool,
    touched_paths: &[String],
) -> bool {
    !speculative_queue
        || force_high_risk_isolation
        || touched_paths.iter().any(|p| path_touches_sumex_dir(p))
}

pub(in crate::engine) fn release_resources_before_queue_wait(
    run_permit: &mut Option<tokio::sync::OwnedSemaphorePermit>,
    initial_ws_opt: &mut Option<VirtualWorkspace>,
) {
    drop(initial_ws_opt.take());
    drop(run_permit.take());
}

pub(in crate::engine) fn promoted_waiter_outcome(
    run_id: &str,
    status: Option<MergeExecutionStatus>,
    auto_merge_mode: AutoMergeMode,
) -> (&'static str, Option<anyhow::Error>) {
    match status {
        Some(MergeExecutionStatus::Failed) => (
            "FAILED",
            Some(anyhow::anyhow!(
                "auto-merge failed during lane head promotion for '{run_id}'"
            )),
        ),
        Some(MergeExecutionStatus::Blocked) => ("BLOCKED_BY_POLICY", None),
        None if auto_merge_mode != AutoMergeMode::Disabled => (
            "FAILED",
            Some(anyhow::anyhow!(
                "auto-merge outcome missing after lane head promotion for '{run_id}'"
            )),
        ),
        _ => ("PASSED", None),
    }
}

pub(in crate::engine) fn resolve_stack_trust_options(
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

pub(in crate::engine) struct LanePromotionGuard<'a> {
    pub(in crate::engine) merge_queue: &'a std::sync::Mutex<sumex_core::SpeculativeMergeQueue>,
    pub(in crate::engine) coordinator:
        Arc<crate::engine::merge_queue_exec::SpeculativeQueueCoordinator>,
    pub(in crate::engine) lane_key: (String, String),
    pub(in crate::engine) head_patch_id: String,
    pub(in crate::engine) promoted_patch_ids: Vec<String>,
    pub(in crate::engine) finished: bool,
}

impl<'a> LanePromotionGuard<'a> {
    pub(in crate::engine) fn new(
        merge_queue: &'a std::sync::Mutex<sumex_core::SpeculativeMergeQueue>,
        coordinator: Arc<crate::engine::merge_queue_exec::SpeculativeQueueCoordinator>,
        lane_key: (String, String),
        head_patch_id: String,
        promoted_patch_ids: Vec<String>,
    ) -> Self {
        Self {
            merge_queue,
            coordinator,
            lane_key,
            head_patch_id,
            promoted_patch_ids,
            finished: false,
        }
    }

    pub(in crate::engine) fn finish_locked(&mut self, mq: &mut sumex_core::SpeculativeMergeQueue) {
        if !self.finished {
            mq.end_lane_promotion(&self.lane_key.0, &self.lane_key.1);
            self.finished = true;
        }
    }
}

impl Drop for LanePromotionGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // Strict lock order: `merge_queue` -> `coordinator.state`.
        let mut invalidated = Vec::new();
        {
            let mut mq = self
                .merge_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if mq.is_lane_promoting(&self.lane_key.0, &self.lane_key.1) {
                for pid in &self.promoted_patch_ids {
                    let _ = self.coordinator.take_entry(pid);
                    if pid != &self.head_patch_id {
                        self.coordinator
                            .record_promoted_outcome(pid.clone(), MergeExecutionStatus::Failed);
                    }
                }
            }
            if !self.promoted_patch_ids.is_empty() {
                invalidated = mq.demote_unmerged_and_invalidate_lane(
                    &self.lane_key.0,
                    &self.lane_key.1,
                    &self.promoted_patch_ids,
                );
            }
            mq.end_lane_promotion(&self.lane_key.0, &self.lane_key.1);
            let lane_has_more = lane_has_pending_entries(&mq, &self.lane_key);
            self.coordinator
                .clear_lane_if_empty(&self.lane_key, lane_has_more);
        }
        self.coordinator.cancel_invalidated(&invalidated);
        self.finished = true;
    }
}

pub(in crate::engine) fn preserve_individual_policy_floor(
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

pub(in crate::engine) fn should_retry_after_wave_error(
    is_cancelled: bool,
    was_respec: bool,
    ext_cancelled: bool,
) -> bool {
    is_cancelled && was_respec && !ext_cancelled
}

pub(in crate::engine) fn merge_gate_receipt(
    individual: &PolicyEvaluation,
    combined: &PolicyEvaluation,
    force_high_risk_isolation: bool,
) -> Option<crate::engine::merge_queue_exec::MergeExecutionReceipt> {
    if individual.decision == PolicyDecision::Block || combined.decision == PolicyDecision::Block {
        Some(crate::engine::merge_queue_exec::MergeExecutionReceipt {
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
        Some(crate::engine::merge_queue_exec::MergeExecutionReceipt {
            status: MergeExecutionStatus::HeldForReview,
            commit_oid: None,
            message: "auto-merge held for human review after combined policy evaluation"
                .to_string(),
        })
    } else {
        None
    }
}

pub(in crate::engine) fn merge_cancel_receivers(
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
