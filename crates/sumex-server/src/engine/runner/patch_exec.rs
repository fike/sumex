// SPDX-License-Identifier: Apache-2.0

use super::*;

impl SumexEngine {
    pub(in crate::engine) async fn execute_patch_inner(
        &self,
        sub: PatchSubmission,
        options: TrustedExecutionOptions,
        observer: Option<mpsc::Sender<pb::RunEvent>>,
        explicit_run_id: Option<String>,
    ) -> Result<RunResult> {
        let _engine_active_run = self.enter_active_run();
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

    pub(in crate::engine) async fn execute_patch_core(
        &self,
        input: PatchCoreInput<'_>,
    ) -> Result<RunResult> {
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
        let touched_paths = initial_ws.touched_paths.clone();
        let mut initial_ws_opt = Some(initial_ws);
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
            release_resources_before_queue_wait(run_permit, &mut initial_ws_opt);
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
        let enqueue_res = {
            let mut mq = self
                .merge_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            mq.try_enqueue(QueuedPatch {
                patch_id: run_id.clone(),
                repo_id: sub.repo_id.clone(),
                base_commit: sub.base_commit.clone(),
                touched_paths: touched_paths.clone(),
                unified_diff: sub.unified_diff.clone(),
                extra_files: sub.extra_files.clone(),
                status: QueueItemStatus::Pending,
            })
        };
        match enqueue_res {
            Ok(()) => {}
            Err(sumex_core::MergeQueueEnqueueError::QueueFull { max_depth }) => {
                drop(initial_ws_opt.take());
                return Err(anyhow::Error::new(ServerOverloadedError).context(format!(
                    "speculative merge queue full (max depth {max_depth})"
                )));
            }
            Err(
                sumex_core::MergeQueueEnqueueError::InvalidPatchId
                | sumex_core::MergeQueueEnqueueError::DuplicatePatchId,
            ) => {
                let ws = match initial_ws_opt.take() {
                    Some(ws) => ws,
                    None => {
                        let _mat_guard = match options.materialize_lock.as_ref() {
                            Some(lock) => Some(lock.lock().await),
                            None => None,
                        };
                        let base_repo_mat = base_repo.clone();
                        let base_commit_mat = sub.base_commit.clone();
                        let unified_diff_mat = sub.unified_diff.clone();
                        let extra_files_mat = sub.extra_files.clone();
                        let apply_unified_diff = !sub.preapplied_diff;
                        tokio::task::spawn_blocking(move || {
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
                        .map_err(|e| {
                            anyhow::anyhow!("failed to materialize virtual workspace: {e}")
                        })?
                    }
                };
                return self
                    .execute_single_non_queued(
                        tx,
                        SingleRunInput {
                            run_id,
                            sub,
                            options,
                            observer,
                            ws,
                            policy_eval: individual_policy,
                            t0,
                        },
                    )
                    .await;
            }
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
                touched_paths,
                policy_files: policy_files.clone(),
                individual_policy: individual_policy.clone(),
                pr_number: options.pr_number,
                head_sha: options.head_sha.clone(),
                epoch_cancel_tx: None,
            },
        );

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
                release_resources_before_queue_wait(run_permit, &mut initial_ws_opt);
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
                release_resources_before_queue_wait(run_permit, &mut initial_ws_opt);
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
                release_resources_before_queue_wait(run_permit, &mut initial_ws_opt);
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
                release_resources_before_queue_wait(run_permit, &mut initial_ws_opt);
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
                drop(initial_ws_opt.take());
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
                            release_resources_before_queue_wait(run_permit, &mut initial_ws_opt);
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
            let promoted_patch_ids = if entered_promotion {
                report
                    .promoted_patches
                    .iter()
                    .map(|p| p.patch_id.clone())
                    .collect()
            } else {
                Vec::new()
            };
            let mut promotion_guard = entered_promotion.then(|| {
                LanePromotionGuard::new(
                    &self.merge_queue,
                    Arc::clone(&self.merge_coordinator),
                    lane_key.clone(),
                    run_id.clone(),
                    promoted_patch_ids,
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
                            let (waiter_state, waiter_err) = promoted_waiter_outcome(
                                &run_id,
                                promoted_outcome,
                                self.merge_queue_config.auto_merge_mode,
                            );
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

    pub(in crate::engine) fn evaluate_patch_with_options(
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

    pub(in crate::engine) fn reject_and_cleanup_queue_entry(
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

    pub(in crate::engine) async fn abort_queued_wait(
        &self,
        input: AbortQueuedWaitInput<'_>,
    ) -> anyhow::Error {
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

    pub(in crate::engine) async fn execute_promoted_merges(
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

    pub(in crate::engine) async fn execute_single_non_queued(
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

    pub(in crate::engine) fn resolve_repo_path(&self, repo_id: &str) -> Option<PathBuf> {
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
