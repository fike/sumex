// SPDX-License-Identifier: Apache-2.0

use super::pipeline_io::{
    collect_and_store_outputs, eval_should_run, is_single_normal_component,
    normalize_rel_path_for_check, overwrite_trusted_pipeline_ts, read_confined_pipeline_ts,
    redact_bytes_dual, redact_diagnostics_with, redact_str_dual, restore_cached_outputs,
};
use super::proto_conv::{policy_to_pb, run_result_to_completed_event, step_to_pb};
use super::queue::{
    ConcurrencyScheduler, RunCancelledError, StepQueueRequest, is_run_cancelled_error,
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
use std::time::Instant;
use sumex_core::cas::unix_now_ms;
use sumex_core::{
    ActionCacheEntry, CachePolicy, QueueItemStatus, QueuedPatch, StoredRun, VirtualWorkspace,
};
use sumex_distill::{DistillRequest, DistilledDiagnostics, EvalVerdict, distill_output};
use sumex_dsl::evaluate_pipeline_ts;
use sumex_policy::{
    AuditActor, AuditRecord, PolicyDecision, PolicyEvaluation, PolicyFileDelta, PolicyFileOp,
    SlsaProvenanceInput, build_slsa_provenance,
};
use sumex_runner::{SandboxRunner, StepDispatchContext};
use tokio::sync::{broadcast, mpsc};
use tracing::{info, warn};
use ulid::Ulid;

pub(crate) const DEFAULT_STEP_STORED_MAX_DIAGNOSTICS: usize = 50;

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

    pub(crate) async fn execute_patch_in_dir(
        &self,
        sub: PatchSubmission,
        trusted_base_repo: PathBuf,
    ) -> Result<RunResult> {
        self.execute_patch_with_events_in_dir(sub, trusted_base_repo, None)
            .await
    }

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
        }

        impl Drop for RunExecutionGuard<'_> {
            fn drop(&mut self) {
                self.engine.unregister_events(&self.run_id);
                if self.queued_in_mq {
                    self.engine
                        .merge_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .report_outcome(&self.run_id, false);
                    self.queued_in_mq = false;
                }
            }
        }

        let _run_permit = self
            .active_run_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::Error::new(ServerOverloadedError))?;
        let _active_run = self.cas.enter_active_run();
        let run_id = explicit_run_id.unwrap_or_else(|| format!("run_{}", Ulid::generate()));
        let tx = self.register_events(&run_id);
        let mut guard = RunExecutionGuard {
            engine: self,
            run_id: run_id.clone(),
            queued_in_mq: false,
        };

        self.execute_patch_core(
            &run_id,
            &tx,
            &mut guard.queued_in_mq,
            sub,
            options,
            observer,
        )
        .await
    }

    async fn execute_patch_core(
        &self,
        run_id: &str,
        tx: &broadcast::Sender<pb::RunEvent>,
        queued_in_mq: &mut bool,
        sub: PatchSubmission,
        options: TrustedExecutionOptions,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
    ) -> Result<RunResult> {
        let base_repo = options.trusted_base_repo;
        let t0 = Instant::now();
        let run_id = run_id.to_string();

        let is_agent = sub.actor.kind == "AGENT";
        let ws = VirtualWorkspace::materialize_with_options(
            base_repo.as_deref(),
            &sub.base_commit,
            &sub.unified_diff,
            &sub.extra_files,
            !sub.preapplied_diff,
        )
        .context("failed to materialize virtual workspace")?;

        if sub.speculative_queue {
            let mut mq = self
                .merge_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if mq.enqueue(QueuedPatch {
                patch_id: run_id.clone(),
                repo_id: sub.repo_id.clone(),
                base_commit: sub.base_commit.clone(),
                touched_paths: ws.touched_paths.clone(),
                unified_diff: sub.unified_diff.clone(),
                extra_files: sub.extra_files.clone(),
                status: QueueItemStatus::Pending,
            }) {
                *queued_in_mq = true;
                let _ = mq.plan_speculative_batches(4);
            }
        }

        // 1. Policy evaluation (Stage 1: Secrets, `.sumex/`, Test Integrity Delta; Stage 2: Blast Radius)
        let mut preimages = ws.extra_file_preimages.clone();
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
        let mut policy_eval = self.policy.evaluate_patch(
            is_agent,
            &ws.touched_paths,
            &sub.unified_diff,
            &policy_files,
        );
        let touched_pipeline_in_diff = ws.touched_paths.iter().any(|p| {
            let norm = normalize_rel_path_for_check(p);
            norm.eq_ignore_ascii_case(".sumex")
                || norm
                    .get(..7)
                    .is_some_and(|pref| pref.eq_ignore_ascii_case(".sumex/"))
        });
        let disk_pipeline_differs =
            options
                .trusted_pipeline_ts
                .as_deref()
                .is_some_and(|trusted_ts| {
                    let p = ws.root.join(".sumex").join("pipeline.ts");
                    match std::fs::symlink_metadata(&p) {
                        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => true,
                        Ok(_) => std::fs::read_to_string(&p).ok().as_deref() != Some(trusted_ts),
                        Err(_) => true,
                    }
                });
        let fork_touched_pipeline = touched_pipeline_in_diff || disk_pipeline_differs;
        if options.force_high_risk_isolation {
            policy_eval.risk_level = sumex_policy::RiskLevel::High;
            if fork_touched_pipeline {
                if !policy_eval
                    .violations
                    .iter()
                    .any(|v| v == "UNTRUSTED_FORK_PR_PIPELINE_PINNED")
                {
                    policy_eval
                        .violations
                        .push("UNTRUSTED_FORK_PR_PIPELINE_PINNED".to_string());
                }
                if policy_eval.decision == PolicyDecision::AutoMerge {
                    policy_eval.decision = PolicyDecision::HumanReviewRequired;
                }
            }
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

        // Hard block on critical policy violations (e.g. secret leaks) before running untrusted code
        if policy_eval.decision == PolicyDecision::Block {
            let patch_to_feedback_ms = t0.elapsed().as_millis() as u64;
            let provenance_cas_hash = self
                .emit_provenance_and_audit(
                    &run_id,
                    &sub,
                    &ws.virtual_tree_hash,
                    "BLOCKED_BY_POLICY",
                    &policy_eval,
                    &[],
                )
                .await?;

            if *queued_in_mq {
                self.merge_queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .report_outcome(&run_id, false);
                *queued_in_mq = false;
            }

            let result = RunResult {
                run_id,
                repo_id: sub.repo_id,
                base_commit: sub.base_commit,
                virtual_tree_hash: ws.virtual_tree_hash,
                state: "BLOCKED_BY_POLICY".to_string(),
                patch_to_feedback_ms,
                policy: policy_eval,
                steps: vec![],
                diagnostics: vec![],
                eval_verdicts: vec![],
                provenance_cas_hash,
            };
            self.record_and_persist_run(&result, &sub.actor, None)
                .await?;
            emit_run_event(
                tx,
                observer.as_ref(),
                run_result_to_completed_event(&result),
            );
            return Ok(result);
        }

        // 2. Load and evaluate `.sumex/pipeline.ts` via oxc + rquickjs sandbox
        let mut pinned_pipeline_written = false;
        let ts_source = if let Some(ref trusted_ts) = options.trusted_pipeline_ts {
            overwrite_trusted_pipeline_ts(&ws.root, trusted_ts)?;
            pinned_pipeline_written = true;
            trusted_ts.clone()
        } else if options.force_high_risk_isolation {
            return Err(anyhow::anyhow!(
                "missing trusted .sumex/pipeline.ts on base commit for untrusted PR"
            ));
        } else {
            read_confined_pipeline_ts(&ws.root)?
        };

        let dag = {
            let _dsl_permit = self
                .dsl_eval_semaphore
                .acquire()
                .await
                .map_err(|_| anyhow::anyhow!("DSL evaluation semaphore closed"))?;
            tokio::task::spawn_blocking(move || evaluate_pipeline_ts(&ts_source))
                .await
                .context("DSL evaluation task panicked")?
                .context("failed to evaluate .sumex/pipeline.ts")?
        };
        for target in &sub.target_steps {
            let known =
                dag.step_by_id(target).is_some() || dag.evals.iter().any(|e| &e.id == target);
            if !known {
                return Err(anyhow::anyhow!("unknown target step or eval '{target}'"));
            }
        }
        let waves = if !sub.target_steps.is_empty() {
            dag.validate_and_plan()?
        } else {
            dag.plan_for_stages(&sub.stages)?
        };

        let mut step_results = Vec::new();
        let mut all_diagnostics = Vec::new();
        let mut any_failed = false;
        let mut file_index = if pinned_pipeline_written {
            sumex_core::WorkspaceFileIndex::scan(&ws.root)?
        } else {
            ws.initial_index.clone()
        };
        let mut wave_had_execution = false;
        let mut passed_steps = std::collections::HashSet::<String>::new();
        let policy_risk_level = format!("{:?}", policy_eval.risk_level).to_uppercase();
        let action_platform = resolve_action_platform();
        let mut cancel_rx_run = options.cancel_rx.clone();
        let step_pr_key = options
            .pr_key
            .clone()
            .or_else(|| sub.actor.session_id.clone())
            .unwrap_or_else(|| run_id.clone());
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

        for wave in waves {
            if cancel_rx_run.as_ref().is_some_and(|rx| *rx.borrow()) {
                let err = anyhow::Error::new(RunCancelledError {
                    reason: "run superseded before starting next wave".to_string(),
                });
                let patch_to_feedback_ms = t0.elapsed().as_millis() as u64;
                if *queued_in_mq {
                    self.merge_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .report_outcome(&run_id, false);
                    *queued_in_mq = false;
                }
                let provenance_cas_hash = self
                    .emit_provenance_and_audit(
                        &run_id,
                        &sub,
                        &ws.virtual_tree_hash,
                        "CANCELLED",
                        &policy_eval,
                        &step_results,
                    )
                    .await
                    .unwrap_or_default();
                let cancelled_result = RunResult {
                    run_id: run_id.clone(),
                    repo_id: sub.repo_id.clone(),
                    base_commit: sub.base_commit.clone(),
                    virtual_tree_hash: ws.virtual_tree_hash.clone(),
                    state: "CANCELLED".to_string(),
                    patch_to_feedback_ms,
                    policy: policy_eval.clone(),
                    steps: step_results,
                    diagnostics: all_diagnostics,
                    eval_verdicts: vec![],
                    provenance_cas_hash,
                };
                let _ = self
                    .record_and_persist_run(&cancelled_result, &sub.actor, Some(&dag))
                    .await;
                emit_run_event(
                    tx,
                    observer.as_ref(),
                    run_result_to_completed_event(&cancelled_result),
                );
                drop(ws);
                return Err(err);
            }
            if wave_had_execution {
                file_index = sumex_core::WorkspaceFileIndex::scan(&ws.root)?;
                wave_had_execution = false;
            }
            let mut wave_join_set = tokio::task::JoinSet::new();
            for step_id in wave {
                if !sub.target_steps.is_empty() && !sub.target_steps.contains(&step_id) {
                    continue;
                }
                let Some(step) = dag.step_by_id(&step_id).cloned() else {
                    continue;
                };
                let upstream_inputs = dag.upstream_interface_inputs(&step.id);
                let step_allows_diff = step
                    .env_allowlist
                    .iter()
                    .any(|k| k == sumex_runner::STEP_DIFF_ENV_VAR);
                let (mut resolved_env, static_env) = sumex_runner::resolve_action_env(&step);
                if step_allows_diff {
                    let diff_key_val = step_diff_sha256.as_ref().map(|h| format!("sha256:{h}"));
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
                };
                let action_key = file_index.compute_scoped_action_key(&key_inputs)?;
                let all_deps_passed = !step.depends_on.is_empty()
                    && dag
                        .transitive_dependencies(&step.id)
                        .iter()
                        .all(|dep| passed_steps.contains(dep));
                let ast_action_key = if step.ast_early_cutoff.enabled && all_deps_passed {
                    file_index.compute_ast_action_key(
                        &ws.root,
                        &key_inputs,
                        &step.ast_early_cutoff.languages,
                    )?
                } else {
                    None
                };

                // Check CAS Action Cache (Exact match first, then sound upstream-interface AST Early Cutoff).
                // Only cache/replay passing (exit_code == 0) outcomes so transient or pre-fix failures
                // cannot poison subsequent runs across identical step inputs.
                if step.cache_policy != CachePolicy::Disabled {
                    let cached_hit = if let Some(c) = self
                        .cas
                        .get_action_cache(&action_key)
                        .await?
                        .filter(|c| c.exit_code == 0)
                    {
                        Some((c, "EXACT_CAS"))
                    } else if let Some(ref ast_key) = ast_action_key {
                        self.cas
                            .get_action_cache(ast_key)
                            .await?
                            .filter(|c| c.exit_code == 0)
                            .map(|c| (c, "AST_EARLY_CUTOFF"))
                    } else {
                        None
                    };

                    if let Some((cached, hit_kind)) = cached_hit
                        && restore_cached_outputs(&self.cas, &ws.root, &cached.outputs).await?
                    {
                        if !cached.outputs.is_empty() {
                            wave_had_execution = true;
                        }
                        passed_steps.insert(step.id.clone());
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
                        };
                        if let Some(dj) = &cached.distilled_json
                            && let Ok(diag) = serde_json::from_str::<DistilledDiagnostics>(dj)
                        {
                            emit_run_event(
                                tx,
                                observer.as_ref(),
                                pb::RunEvent {
                                    run_id: run_id.clone(),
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
                        continue;
                    }
                }

                // Cache miss -> run in parallel within the wave
                let runner = self.runner.clone();
                let cas = self.cas.clone();
                let secrets = self.secrets.clone();
                let runtime_secrets = self.runtime_secrets.clone();
                let step_queue = self.step_queue.clone();
                let metrics_step = self.metrics.clone();
                let cancel_rx_step = options.cancel_rx.clone();
                let repo_id_step = sub.repo_id.clone();
                let pr_key_step = step_pr_key.clone();
                let pipeline_group_limit = step
                    .concurrency_group
                    .as_deref()
                    .and_then(|g| dag.concurrency_limits.get(g).copied());
                let ws_root = ws.root.clone();
                let run_id_c = run_id.clone();
                let tx_c = tx.clone();
                let observer_c = observer.clone();
                let dispatch_ctx = StepDispatchContext {
                    repo_id: sub.repo_id.clone(),
                    risk_level: policy_risk_level.clone(),
                    file_hashes: file_index.files().clone(),
                    symlinks: file_index.symlinks().clone(),
                    upstream_inputs: upstream_inputs.clone(),
                    step_diff: if step_allows_diff {
                        step_diff.clone()
                    } else {
                        None
                    },
                };

                wave_join_set.spawn(async move {
                    let _concurrency_permit = if let Some(ref group) = step.concurrency_group {
                        let tx_q = tx_c.clone();
                        let obs_q = observer_c.clone();
                        let run_id_q = run_id_c.clone();
                        let permit = step_queue
                            .acquire(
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
                                &|info| {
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
                                },
                            )
                            .await?;
                        metrics_step.record_queue_wait_ms(permit.waited_ms());
                        Some(permit)
                    } else {
                        None
                    };

                    if cancel_rx_step.as_ref().is_some_and(|rx| *rx.borrow()) {
                        return Err(anyhow::Error::new(RunCancelledError {
                            reason: format!("run cancelled before starting step '{}'", step.id),
                        }));
                    }

                    emit_run_event(
                        &tx_c,
                        observer_c.as_ref(),
                        pb::RunEvent {
                            run_id: run_id_c.clone(),
                            timestamp_unix_ms: unix_now_ms(),
                            payload: Some(pb::run_event::Payload::StepStarted(
                                pb::StepStartedEvent {
                                    step_id: step.id.clone(),
                                    runner_backend: runner.backend_name().to_string(),
                                    vm_boot_ms: 0,
                                },
                            )),
                        },
                    );

                    let retry_enabled =
                        step.flakiness.retry_on_fail && step.flakiness.max_retries > 0;
                    let mut reexecutions: u8 = 0;
                    let mut flaky_detected = false;
                    let mut attempt_logs: Vec<(String, i32, Vec<u8>, Vec<u8>)> = Vec::new();
                    let (exec, clean_stdout, clean_stderr) = if retry_enabled {
                        async fn run_isolated_attempt(
                            runner: &Arc<dyn SandboxRunner>,
                            ws_root: &Path,
                            step: &sumex_core::StepSpec,
                            dispatch_ctx: &StepDispatchContext,
                            mut cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
                        ) -> anyhow::Result<(
                            sumex_runner::StepExecutionOutput,
                            Vec<sumex_core::patch::CollectedOutput>,
                        )> {
                            let overlay = sumex_runner::OverlayMount::mount_or_copy(ws_root)?;
                            let out = tokio::select! {
                                biased;
                                () = wait_for_shutdown(&mut cancel_rx) => {
                                    return Err(anyhow::Error::new(RunCancelledError {
                                        reason: format!("run cancelled during step '{}'", step.id),
                                    }));
                                }
                                res = runner.execute_step_with_context(&overlay.merged_dir, step, dispatch_ctx) => res?,
                            };
                            let collected = if out.exit_code == 0 && !step.outputs.is_empty() {
                                sumex_core::patch::collect_declared_output_files(
                                    &overlay.merged_dir,
                                    &step.outputs,
                                )?
                            } else {
                                Vec::new()
                            };
                            drop(overlay);
                            Ok((out, collected))
                        }

                        let (first_exec, first_outputs) = run_isolated_attempt(
                            &runner,
                            &ws_root,
                            &step,
                            &dispatch_ctx,
                            cancel_rx_step.clone(),
                        )
                        .await?;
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
                                reexecutions = reexecutions.saturating_add(1);
                                let (retry_exec, retry_outputs) = run_isolated_attempt(
                                    &runner,
                                    &ws_root,
                                    &step,
                                    &dispatch_ctx,
                                    cancel_rx_step.clone(),
                                )
                                .await?;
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
                            sumex_core::patch::write_declared_outputs(&ws_root, &collected)?;
                        }
                        chosen_exec.duration_ms = total_duration_ms;
                        chosen_exec.vm_boot_ms = total_vm_boot_ms;
                        (chosen_exec, chosen_stdout, chosen_stderr)
                    } else {
                        let mut cancel_rx_exec = cancel_rx_step.clone();
                        let first_exec = tokio::select! {
                            biased;
                            () = wait_for_shutdown(&mut cancel_rx_exec) => {
                                return Err(anyhow::Error::new(RunCancelledError {
                                    reason: format!("run cancelled during step '{}'", step.id),
                                }));
                            }
                            res = runner.execute_step_with_context(&ws_root, &step, &dispatch_ctx) => res?,
                        };
                        // Redact any Control Plane secrets or token patterns BEFORE storing in CAS or distilling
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
                    let raw_log_hash = cas.put_blob(&raw_combined).await?;

                    let passed = exec.exit_code == 0;
                    let mut distilled_opt: Option<DistilledDiagnostics> = None;
                    let mut distilled_json: Option<String> = None;
                    let should_distill =
                        !passed || step.distiller == sumex_core::DistillerKind::Sarif;

                    if should_distill {
                        let diag_ws =
                            sumex_runner::resolve_contained_workdir(&ws_root, &step.workdir)
                                .unwrap_or_else(|_| ws_root.clone());
                        let mut diag = distill_output(&DistillRequest {
                            run_id: &run_id_c,
                            step_id: &step.id,
                            kind: &step.distiller,
                            raw_stdout: &clean_stdout,
                            raw_stderr: &clean_stderr,
                            raw_log_cas_hash: &raw_log_hash,
                            workspace_root: Some(&diag_ws),
                            max_diagnostics: DEFAULT_STEP_STORED_MAX_DIAGNOSTICS,
                            max_tokens: None,
                        });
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

                    if passed && step.cache_policy == CachePolicy::ReadWrite && !flaky_detected {
                        let cached_outputs =
                            collect_and_store_outputs(&cas, &ws_root, &step.outputs).await?;
                        let entry = ActionCacheEntry {
                            action_key,
                            exit_code: exec.exit_code,
                            raw_log_cas_hash: raw_log_hash.clone(),
                            distilled_json: distilled_json.clone(),
                            duration_ms: exec.duration_ms,
                            outputs: cached_outputs.clone(),
                        };
                        let _ = cas.put_action_cache(&entry).await;

                        if let Some(ast_key) = ast_action_key {
                            let ast_entry = ActionCacheEntry {
                                action_key: ast_key,
                                exit_code: exec.exit_code,
                                raw_log_cas_hash: raw_log_hash.clone(),
                                distilled_json,
                                duration_ms: exec.duration_ms,
                                outputs: cached_outputs,
                            };
                            let _ = cas.put_action_cache(&ast_entry).await;
                        }
                    }

                    let summary = RunStepResult {
                        step_id: step.id.clone(),
                        state: if passed { "PASSED" } else { "FAILED" }.to_string(),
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

                    Ok::<(RunStepResult, Option<DistilledDiagnostics>), anyhow::Error>((
                        summary,
                        distilled_opt,
                    ))
                });
            }

            if !wave_join_set.is_empty() {
                wave_had_execution = true;
            }
            let mut wave_runner_err: Option<anyhow::Error> = None;
            loop {
                let next_joined = if wave_join_set.is_empty() {
                    None
                } else {
                    tokio::select! {
                        biased;
                        () = wait_for_shutdown(&mut cancel_rx_run) => {
                            wave_runner_err = Some(anyhow::Error::new(RunCancelledError {
                                reason: "run superseded while executing DAG wave".to_string(),
                            }));
                            break;
                        }
                        joined = wave_join_set.join_next() => joined,
                    }
                };
                let Some(joined) = next_joined else {
                    break;
                };
                match joined {
                    Ok(Ok((summary, diag_opt))) => {
                        if summary.state == "PASSED" {
                            passed_steps.insert(summary.step_id.clone());
                        } else {
                            any_failed = true;
                        }
                        if let Some(d) = diag_opt {
                            self.compression_ratio_hist
                                .record(d.compression.compression_ratio, &[]);
                            all_diagnostics.push(d);
                        }
                        step_results.push(summary);
                    }
                    Ok(Err(step_err)) => {
                        wave_runner_err = Some(step_err);
                        break;
                    }
                    Err(join_err) => {
                        wave_runner_err =
                            Some(anyhow::anyhow!("step worker task failed: {join_err}"));
                        break;
                    }
                }
            }
            if let Some(err) = wave_runner_err {
                wave_join_set.abort_all();
                while wave_join_set.join_next().await.is_some() {}
                let term_state = if is_run_cancelled_error(&err) {
                    "CANCELLED"
                } else {
                    "FAILED"
                };
                let patch_to_feedback_ms = t0.elapsed().as_millis() as u64;
                if *queued_in_mq {
                    self.merge_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .report_outcome(&run_id, false);
                    *queued_in_mq = false;
                }
                let provenance_cas_hash = self
                    .emit_provenance_and_audit(
                        &run_id,
                        &sub,
                        &ws.virtual_tree_hash,
                        term_state,
                        &policy_eval,
                        &step_results,
                    )
                    .await
                    .unwrap_or_default();
                let failed_result = RunResult {
                    run_id: run_id.clone(),
                    repo_id: sub.repo_id.clone(),
                    base_commit: sub.base_commit.clone(),
                    virtual_tree_hash: ws.virtual_tree_hash.clone(),
                    state: term_state.to_string(),
                    patch_to_feedback_ms,
                    policy: policy_eval.clone(),
                    steps: step_results,
                    diagnostics: all_diagnostics,
                    eval_verdicts: vec![],
                    provenance_cas_hash,
                };
                let _ = self
                    .record_and_persist_run(&failed_result, &sub.actor, Some(&dag))
                    .await;
                emit_run_event(
                    tx,
                    observer.as_ref(),
                    run_result_to_completed_event(&failed_result),
                );
                drop(ws);
                return Err(err);
            }

            if any_failed {
                break;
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
                    if !eval_should_run(eval_spec, &dag, &sub, &passed_steps) {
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
                    if !eval_should_run(eval_spec, &dag, &sub, &passed_steps) {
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

        let patch_to_feedback_ms = t0.elapsed().as_millis() as u64;
        let final_state = if any_failed { "FAILED" } else { "PASSED" }.to_string();

        if *queued_in_mq {
            self.merge_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .report_outcome(&run_id, !any_failed);
            *queued_in_mq = false;
        }

        // 4. Emit SLSA Provenance v1.0 attestation into CAS + append immutable Audit Trail
        let provenance_cas_hash = self
            .emit_provenance_and_audit(
                &run_id,
                &sub,
                &ws.virtual_tree_hash,
                &final_state,
                &policy_eval,
                &step_results,
            )
            .await?;

        let result = RunResult {
            run_id: run_id.clone(),
            repo_id: sub.repo_id,
            base_commit: sub.base_commit,
            virtual_tree_hash: ws.virtual_tree_hash,
            state: final_state.clone(),
            patch_to_feedback_ms,
            policy: policy_eval,
            steps: step_results,
            diagnostics: all_diagnostics,
            eval_verdicts,
            provenance_cas_hash: provenance_cas_hash.clone(),
        };

        self.record_and_persist_run(&result, &sub.actor, Some(&dag))
            .await?;

        emit_run_event(
            tx,
            observer.as_ref(),
            run_result_to_completed_event(&result),
        );

        info!(
            run_id = %result.run_id,
            state = %result.state,
            patch_to_feedback_ms = result.patch_to_feedback_ms,
            provenance = %result.provenance_cas_hash,
            "completed speculative patch run"
        );

        Ok(result)
    }

    async fn emit_provenance_and_audit(
        &self,
        run_id: &str,
        sub: &PatchSubmission,
        virtual_tree_hash: &str,
        run_state: &str,
        policy_eval: &PolicyEvaluation,
        steps: &[RunStepResult],
    ) -> Result<String> {
        let now = unix_now_ms();
        let step_hashes: Vec<(String, String)> = steps
            .iter()
            .map(|s| (s.step_id.clone(), s.raw_log_cas_hash.clone()))
            .collect();
        let slsa = build_slsa_provenance(&SlsaProvenanceInput {
            run_id,
            repo_id: &sub.repo_id,
            base_commit: &sub.base_commit,
            virtual_tree_hash,
            runner_backend: self.runner.backend_name(),
            actor: &sub.actor,
            step_log_hashes: &step_hashes,
            finished_on_unix_ms: now,
        });
        let slsa_bytes = serde_json::to_vec(&slsa)?;
        let provenance_cas_hash = self.cas.put_blob(&slsa_bytes).await?;

        let mut audit = self.audit_log.lock().await;
        audit.append(AuditRecord {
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
        })?;

        Ok(provenance_cas_hash)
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
            self.cas.upsert_run(&stored).await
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
