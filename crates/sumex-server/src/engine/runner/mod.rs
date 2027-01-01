// SPDX-License-Identifier: Apache-2.0

use crate::engine::dag_scheduler::DagReadyQueue;
use crate::engine::merge_queue_exec::{
    AutoMergeMode, MergeCommitRequest, MergeEntryMeta, MergeExecutionStatus, PolicyStackLayer,
    PromotedLayer, evaluate_combined_stack_policy, promoted_layer_from_meta,
};
use crate::engine::pipeline_io::{
    collect_and_store_outputs, eval_should_run, is_single_normal_component,
    normalize_rel_path_for_check, overwrite_trusted_pipeline_ts, read_confined_pipeline_ts,
    redact_bytes_dual, redact_diagnostics_with, redact_str_dual, restore_cached_outputs,
};
use crate::engine::proto_conv::{policy_to_pb, run_result_to_completed_event, step_to_pb};
use crate::engine::queue::{
    ConcurrencyScheduler, QueueFullError, RunCancelledError, StepQueueRequest,
    is_run_cancelled_error,
};
use crate::engine::runner_types::*;
use crate::engine::session_cache::{MAX_SESSION_ATTEMPTS_CACHE, SESSION_ATTEMPTS_TTL_MS};
use crate::engine::types::{
    PatchSubmission, RunResult, RunStepResult, ServerOverloadedError, TrustedExecutionOptions,
    emit_run_event, resolve_action_platform, wait_for_shutdown,
};
use crate::engine::{SumexEngine, pb};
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

mod dag_exec;
mod finalize;
mod gate;
mod helpers;
mod patch_exec;

pub(in crate::engine) use gate::RunLeaseScopeGuard;
use gate::{EngineConcurrencyGate, EngineGateOutcome};
pub(crate) use helpers::{
    DEFAULT_STEP_STORED_MAX_DIAGNOSTICS, build_slsa_statement_for_run,
    collect_effective_run_stages, compose_step_unified_diff, decode_mutant_cache_updates,
    encode_mutant_cache_seed, is_provenance_signing_authorized, sort_wave_lpt,
    strict_slsa_required,
};
pub(in crate::engine) use helpers::{
    LanePromotionGuard, MAX_SPECULATION_RETRIES, apply_best_effort, await_merge_queue_signal,
    compute_allow_compiler_cache_write, compute_allow_warm_trunk_routing,
    compute_authoritative_release, compute_hydrate_cargo_target_seed, emit_wave_cancelled_step,
    exceeded_respec_retries, lane_has_pending_entries, merge_cancel_receivers, merge_gate_receipt,
    path_touches_sumex_dir, preserve_individual_policy_floor, promoted_waiter_outcome,
    queue_contains_patch, reacquire_run_permit, record_step_cache_telemetry,
    release_resources_before_queue_wait, resolve_stack_trust_options,
    should_bypass_speculative_queue, should_retry_after_wave_error,
    should_wait_after_stack_conflict, step_needs_release_github_token,
};
pub(in crate::engine) use helpers::{
    WaveIndexAction, classify_wave_index_action, resolve_target_execution_plan,
    should_compute_ast_action_key, should_defer_full_scan_until_in_flight_drains,
    step_mutated_in_place, step_terminal_state,
};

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
}

#[cfg(test)]
#[path = "../runner_tests.rs"]
mod merge_queue_runner_tests;
